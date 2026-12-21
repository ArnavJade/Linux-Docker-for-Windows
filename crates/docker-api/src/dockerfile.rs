//! Dockerfile syntax: instructions, words with quotes and variables, durations.
type Res<T> = Result<T, String>;

pub struct Instr {
    /// Keyword, upper case.
    pub kw: String,
    /// `--name=value` flags in front of the arguments.
    pub flags: Vec<(String, String)>,
    pub rest: String,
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
        Instr { kw, flags, rest }
    }

    pub fn text(&self) -> String {
        let mut s = self.kw.clone();
        for (k, v) in &self.flags {
            s += &format!(" --{k}={v}");
        }
        format!("{s} {}", self.rest)
    }
}

/// The instructions of a Dockerfile and its escape character.
pub fn parse(text: &str) -> (Vec<Instr>, char) {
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
    for l in lines {
        if l.trim_start().starts_with('#') || l.trim().is_empty() {
            continue; // also between the lines of one instruction
        }
        match l.trim_end().strip_suffix(esc) {
            Some(part) => cur += part,
            None => {
                cur += l;
                out.push(Instr::new(&std::mem::take(&mut cur)));
            }
        }
    }
    if !cur.trim().is_empty() {
        out.push(Instr::new(&cur));
    }
    (out, esc)
}

pub type Lookup<'a> = &'a dyn Fn(&str) -> Option<String>;

/// `s` with quotes removed and `$x`, `${x}`, `${x:-w}`, `${x:+w}` replaced; split at
/// blanks outside quotes when `split` is set.
pub fn words(s: &str, esc: char, split: bool, get: Lookup) -> Res<Vec<String>> {
    let (mut out, mut cur, mut any) = (Vec::new(), String::new(), false);
    let mut quote = None;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            _ if c == esc && quote != Some('\'') => {
                any = true;
                match it.next() {
                    Some(n) if quote.is_none() || n == '"' || n == '$' || n == esc => cur.push(n),
                    Some(n) => cur.extend([c, n]),
                    None => cur.push(c),
                }
            }
            '"' | '\'' if quote.is_none() => (quote, any) = (Some(c), true),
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
        );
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
        assert!(w("'a").is_err() && w("${A").is_err() && w("${A?x}").is_err());
        assert_eq!(duration("1m30s"), Ok(90_000_000_000));
        assert_eq!(duration("1.5ms"), Ok(1_500_000));
        assert!(duration("5").is_err());
        assert_eq!(json_args(r#"["a", "b c"]"#).unwrap(), ["a", "b c"]);
        assert!(json_args("[ -f x ]").is_none());
    }
}
