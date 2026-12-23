//! Dockerfile syntax: instructions, words with quotes and variables, durations.
type Res<T> = Result<T, String>;

/// A here-document (`<<EOF`) of RUN, COPY or ADD.
pub struct Doc {
    pub name: String,
    /// The name was quoted: no variables in the text.
    pub quoted: bool,
    /// `<<-`: without the tabs that begin its lines.
    tabs: bool,
    /// The lines up to the name, as written.
    pub raw: String,
}

impl Doc {
    pub fn text(&self) -> String {
        let strip = |l| {
            if self.tabs {
                str::trim_start_matches(l, '\t')
            } else {
                l
            }
        };
        self.raw.split_inclusive('\n').map(strip).collect()
    }
}

/// The here-documents that `rest` announces, without their text. Like BuildKit: `<<` counts
/// at the start of a word (`3<<EOF` too), outside quotes.
fn docs_of(rest: &str) -> Vec<Doc> {
    let (mut out, mut quote, mut start) = (Vec::new(), None, true);
    let mut it = rest.char_indices();
    while let Some((at, c)) = it.next() {
        let word = rest[at..].trim_start_matches(|c: char| c.is_ascii_digit());
        if start
            && quote.is_none()
            && let Some(w) = word.strip_prefix("<<")
        {
            let (tabs, w) = w.strip_prefix('-').map_or((false, w), |w| (true, w));
            let end = |c: char| c.is_whitespace() || "<>|&;()".contains(c);
            let w = &w[..w.find(end).unwrap_or(w.len())];
            let name = w.replace(['"', '\''], "");
            if !name.is_empty() {
                out.push(Doc {
                    quoted: name != w,
                    name,
                    tabs,
                    raw: String::new(),
                });
            }
        }
        match c {
            '\\' if quote != Some('\'') => drop(it.next()),
            '"' | '\'' if quote.is_none() => quote = Some(c),
            _ if Some(c) == quote => quote = None,
            _ => {}
        }
        start = c.is_whitespace();
    }
    out
}

/// Is this word of a COPY one of `docs_of`?
pub fn is_doc(word: &str) -> bool {
    !docs_of(word).is_empty()
}

pub struct Instr {
    /// Keyword, upper case.
    pub kw: String,
    /// `--name=value` flags in front of the arguments.
    pub flags: Vec<(String, String)>,
    pub rest: String,
    pub docs: Vec<Doc>,
}

impl Instr {
    pub fn new(line: &str) -> Instr {
        let cut = |s: &str| match s.split_once(char::is_whitespace) {
            Some((a, b)) => (a.to_string(), b.trim_start().to_string()),
            None => (s.to_string(), String::new()),
        };
        let (kw, mut rest) = cut(line.trim());
        let kw = kw.to_ascii_uppercase();
        let mut flags = Vec::new();
        let flagged = ["FROM", "RUN", "COPY", "ADD", "HEALTHCHECK"].contains(&kw.as_str());
        while flagged && rest.starts_with("--") {
            let (f, r) = cut(&rest);
            let (k, v) = f[2..].split_once('=').unwrap_or((&f[2..], ""));
            flags.push((k.to_string(), v.to_string()));
            rest = r;
        }
        let heredoc = ["RUN", "COPY", "ADD"].contains(&kw.as_str());
        let docs = if heredoc { docs_of(&rest) } else { vec![] };
        Instr {
            kw,
            flags,
            rest,
            docs,
        }
    }

    pub fn text(&self) -> String {
        let mut s = self.kw.clone();
        for (k, v) in &self.flags {
            s += &format!(" --{k}={v}");
        }
        s += &format!(" {}", self.rest);
        for d in &self.docs {
            s += &format!("\n{}{}", d.raw, d.name);
        }
        s
    }
}

/// The instructions of a Dockerfile and its escape character.
pub fn parse(text: &str) -> Res<(Vec<Instr>, char)> {
    let mut esc = '\\';
    let mut lines = text.trim_start_matches('\u{feff}').lines().peekable();
    // parser directives come before anything else
    while let Some(d) = lines.peek().and_then(|l| l.trim().strip_prefix('#')) {
        let Some((k, v)) = d.split_once('=') else {
            break;
        };
        if k.trim().eq_ignore_ascii_case("escape") && v.trim() == "`" {
            esc = '`';
        }
        lines.next();
    }
    let (mut out, mut cur) = (Vec::new(), String::new());
    while let Some(l) = lines.next() {
        if l.trim_start().starts_with('#') || l.trim().is_empty() {
            continue; // also between the lines of one instruction
        }
        match l.trim_end().strip_suffix(esc) {
            Some(part) => cur += part,
            None => {
                cur += l;
                let mut i = Instr::new(&std::mem::take(&mut cur));
                for d in &mut i.docs {
                    loop {
                        let l = lines.next().ok_or("unterminated heredoc")?;
                        let bare = if d.tabs {
                            l.trim_start_matches('\t')
                        } else {
                            l
                        };
                        if bare == d.name {
                            break;
                        }
                        d.raw += l;
                        d.raw.push('\n');
                    }
                }
                out.push(i);
            }
        }
    }
    if !cur.trim().is_empty() {
        out.push(Instr::new(&cur));
    }
    Ok((out, esc))
}

pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// `s` with quotes removed and `$x`, `${x}`, `${x:-w}`, `${x:+w}` replaced; split at
/// blanks outside quotes when `split` is set.
pub fn words(s: &str, esc: char, split: bool, get: Lookup) -> Res<Vec<String>> {
    expand(s, esc, split, false, get)
}

/// The text of a here-document with its variables replaced; quotes stay.
pub fn vars(s: &str, esc: char, get: Lookup) -> Res<String> {
    Ok(expand(s, esc, false, true, get)?.concat())
}

fn expand(s: &str, esc: char, split: bool, doc: bool, get: Lookup) -> Res<Vec<String>> {
    let (mut out, mut cur, mut any) = (Vec::new(), String::new(), false);
    let mut quote = None;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            _ if c == esc && quote != Some('\'') => {
                any = true;
                match it.next() {
                    Some(n) if quote.is_none() && !doc || n == '"' || n == '$' || n == esc => {
                        cur.push(n)
                    }
                    Some(n) => cur.extend([c, n]),
                    None => cur.push(c),
                }
            }
            '"' | '\'' if quote.is_none() && !doc => (quote, any) = (Some(c), true),
            _ if Some(c) == quote => quote = None,
            '$' if quote != Some('\'') => {
                if it.next_if_eq(&'{').is_some() {
                    let (mut body, mut depth) = (String::new(), 1);
                    for c in it.by_ref() {
                        depth += (c == '{') as i32 - (c == '}') as i32;
                        if depth == 0 {
                            break;
                        }
                        body.push(c);
                    }
                    if depth != 0 {
                        return Err(format!("unterminated ${{ in {s}"));
                    }
                    cur += &braces(&body, esc, get)?;
                } else {
                    let mut name = String::new();
                    while let Some(c) = it.next_if(|c| c.is_ascii_alphanumeric() || *c == '_') {
                        name.push(c);
                    }
                    if name.is_empty() {
                        cur.push('$');
                    } else {
                        cur += &get(&name).unwrap_or_default();
                    }
                }
            }
            _ if split && quote.is_none() && c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            _ => cur.push(c),
        }
    }
    if quote.is_some() {
        return Err(format!("unterminated quote in {s}"));
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

/// The value of `${body}`.
fn braces(body: &str, esc: char, get: Lookup) -> Res<String> {
    let end = body
        .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .unwrap_or(body.len());
    let (name, op) = body.split_at(end);
    let v = get(name);
    let (colon, op) = match op.strip_prefix(':') {
        Some(o) => (true, o),
        None => (false, op),
    };
    let set = v.as_ref().is_some_and(|v| !colon || !v.is_empty());
    let word = |w: &str| Ok(words(w, esc, false, get)?.concat());
    match op.chars().next() {
        None if !colon => Ok(v.unwrap_or_default()),
        Some('-') if set => Ok(v.unwrap_or_default()),
        Some('+') if !set => Ok(String::new()),
        Some('-' | '+') => word(&op[1..]),
        _ => Err(format!("unsupported modifier in ${{{body}}}")),
    }
}

/// The arguments in JSON (`["a", "b"]`) form.
pub fn json_args(s: &str) -> Option<Vec<String>> {
    serde_json::from_str(s).ok()
}

/// Go duration ("1m30s") in ns.
pub fn duration(s: &str) -> Res<u64> {
    const UNITS: [(&str, f64); 6] = [
        ("ms", 1e6),
        ("us", 1e3),
        ("ns", 1.0),
        ("h", 3.6e12),
        ("m", 6e10),
        ("s", 1e9),
    ];
    let bad = || format!("invalid duration \"{s}\"");
    let (mut rest, mut ns) = (s, 0.0);
    while !rest.is_empty() {
        let i = rest
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .ok_or_else(bad)?;
        let n: f64 = rest[..i].parse().map_err(|_| bad())?;
        rest = &rest[i..];
        let unit = UNITS.iter().find(|(u, _)| rest.starts_with(u));
        let (u, f) = unit.ok_or_else(bad)?;
        ns += n * f;
        rest = &rest[u.len()..];
    }
    Ok(ns as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dockerfile_syntax() {
        let (v, esc) = parse(
            "# syntax=docker/dockerfile:1\n# escape=`\n\nfrom a as b\n# c\nRUN x `\n  # inside\n\n  && y\ncopy --from=b --chown=1:2 a b\nEXPOSE 1",
        )
        .unwrap();
        let t: Vec<String> = v.iter().map(Instr::text).collect();
        assert_eq!(
            (esc, t),
            (
                '`',
                [
                    "FROM a as b",
                    "RUN x   && y",
                    "COPY --from=b --chown=1:2 a b",
                    "EXPOSE 1"
                ]
                .map(String::from)
                .to_vec()
            )
        );
        let (v, _) = parse(
            "RUN <<A cat <<-'B' >f \"<<C\" $((1<<2)) <<<D\n# x\n\n $E\\\nA\n\t\ty\n\tB\nCOPY <<\"q\" /\nq\nCMD <<A",
        )
        .unwrap();
        let docs = |i: &Instr| -> Vec<_> {
            let d = i.docs.iter();
            d.map(|d| (d.name.clone(), d.quoted, d.text())).collect()
        };
        let doc = |n: &str, q, t: &str| (n.to_string(), q, t.to_string());
        let run = [doc("A", false, "# x\n\n $E\\\n"), doc("B", true, "y\n")];
        assert_eq!((v.len(), docs(&v[0])), (3, run.to_vec()));
        assert_eq!(docs(&v[1]), [doc("q", true, "")]);
        assert!(docs(&v[2]).is_empty() && is_doc("<<A") && !is_doc("a<<A"));
        assert!(parse("RUN <<A\nx").is_err());
        let get = |k: &str| match k {
            "A" => Some("one two".to_string()),
            "E" => Some(String::new()),
            _ => None,
        };
        let w = |s: &str| words(s, '\\', true, &get);
        assert_eq!(
            w(r#"$A x${A}y '$A' "$A" \$A "a\"b" "" $N"#).unwrap(),
            ["one two", "xone twoy", "$A", "one two", "$A", "a\"b", ""]
        );
        assert_eq!(
            w("${E:-d} ${E-d}. ${N:-${A}} ${A:+s} ${N:+s}.").unwrap(),
            ["d", ".", "one two", "s", "."]
        );
        let t = vars("'$A' \"\\$A\" \\n", '\\', &get);
        assert_eq!(t.unwrap(), "'one two' \"$A\" \\n");
        assert!(w("'a").is_err() && w("${A").is_err() && w("${A?x}").is_err());
        assert_eq!(duration("1m30s"), Ok(90_000_000_000));
        assert_eq!(duration("1.5ms"), Ok(1_500_000));
        assert!(duration("5").is_err());
        assert_eq!(json_args(r#"["a", "b c"]"#).unwrap(), ["a", "b c"]);
        assert!(json_args("[ -f x ]").is_none());
    }
}
