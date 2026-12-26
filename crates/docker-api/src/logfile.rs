//! The json-file log driver: `ID-json.log`, rotated to `.1`, `.2` ... (`max-size`,
//! `max-file`) and read back line by line.
use serde_json::{Value, json};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::state::Chunk;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Limits {
    /// None: never rotate.
    max_size: Option<u64>,
    max_file: u32,
}

/// docker's `units.FromHumanSize`: "10m" is ten million bytes.
fn human_size(s: &str) -> Option<u64> {
    let t = s.strip_suffix(['b', 'B']).unwrap_or(s);
    let t = t.strip_suffix(['i', 'I']).unwrap_or(t);
    let power = t.chars().last().and_then(|c| {
        let at = "kmgtp".find(c.to_ascii_lowercase())?;
        Some(at as i32 + 1)
    });
    let t = &t[..t.len() - power.is_some() as usize];
    let n: f64 = t.strip_suffix(' ').unwrap_or(t).parse().ok()?;
    let n = n * 1000f64.powi(power.unwrap_or(0));
    (n.is_finite() && n >= 0.0).then_some(n as u64)
}

impl Limits {
    /// From `HostConfig.LogConfig`, checked as moby's json-file driver does.
    pub fn parse(config: &Value) -> Result<Limits, String> {
        let mut l = Limits {
            max_size: None,
            max_file: 1,
        };
        if !matches!(config["Type"].as_str(), None | Some("" | "json-file")) {
            return Ok(l);
        }
        for (k, v) in config["Config"].as_object().into_iter().flatten() {
            let v = v.as_str().unwrap_or("");
            match k.as_str() {
                "max-size" => match human_size(v) {
                    Some(n) if n > 0 => l.max_size = Some(n),
                    _ => return Err("max-size must be a positive number".into()),
                },
                "max-file" => match v.parse::<i64>() {
                    Ok(n) if n >= 1 => l.max_file = n.min(u32::MAX as i64) as u32,
                    Ok(_) => return Err("max-file cannot be less than 1".into()),
                    Err(e) => return Err(format!("invalid max-file \"{v}\": {e}")),
                },
                // shortcut: `compress` leaves the old files as they are; the rest
                // (labels, tag, delivery mode) changes nothing here
                "compress" | "labels" | "labels-regex" | "env" | "env-regex" | "tag" | "mode"
                | "max-buffer-size" => {}
                _ => return Err(format!("unknown log opt '{k}' for json-file log driver")),
            }
        }
        Ok(l)
    }
}

fn numbered(path: &Path, n: impl std::fmt::Display) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(format!(".{n}"));
    p.into()
}

pub struct LogFile {
    path: PathBuf,
    /// None once the container is removed.
    file: Option<File>,
    size: u64,
    limits: Limits,
    rotations: u64,
}

fn append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

impl LogFile {
    pub fn open(path: PathBuf, limits: Limits) -> io::Result<LogFile> {
        let file = append(&path)?;
        let size = file.metadata()?.len();
        Ok(LogFile {
            path,
            file: Some(file),
            size,
            limits,
            rotations: 0,
        })
    }

    /// The rotated files there are, `.1` first.
    fn rotated(&self) -> Vec<PathBuf> {
        (1..self.limits.max_file)
            .map(|n| numbered(&self.path, n))
            .take_while(|p| p.exists())
            .collect()
    }

    /// Renames and never overwrites or deletes in place: a reader may have any of the
    /// files open.
    fn rotate(&mut self) -> io::Result<()> {
        self.rotations += 1;
        let aside = numbered(&self.path, format_args!("old{}", self.rotations));
        let old = self.rotated();
        if self.limits.max_file == 1 {
            fs::rename(&self.path, &aside)?;
        } else {
            let full = old.len() + 1 == self.limits.max_file as usize;
            if full {
                fs::rename(&old[old.len() - 1], &aside)?;
            }
            let keep = old.len() - full as usize;
            for (k, p) in old[..keep].iter().enumerate().rev() {
                fs::rename(p, numbered(&self.path, k + 2))?;
            }
            fs::rename(&self.path, numbered(&self.path, 1))?;
        }
        let _ = fs::remove_file(aside);
        self.file = Some(append(&self.path)?);
        self.size = 0;
        Ok(())
    }

    /// One entry for each line of `chunk`, as docker writes them.
    pub fn write(&mut self, chunk: &Chunk) {
        if self.file.is_none() {
            return;
        }
        let stream = if chunk.0 == 1 { "stdout" } else { "stderr" };
        let mut buf = String::new();
        for part in chunk.1.split_inclusive(|b| *b == b'\n') {
            let full = |max| self.size + buf.len() as u64 >= max;
            if self.limits.max_size.is_some_and(full) {
                self.flush(&mut buf);
                let _ = self.rotate(); // on failure the file grows on
            }
            let text = String::from_utf8_lossy(part);
            let line = json!({"log": text, "stream": stream, "time": chunk.2});
            buf += &format!("{line}\n");
        }
        self.flush(&mut buf);
    }

    fn flush(&mut self, buf: &mut String) {
        if let Some(f) = self.file.as_mut()
            && f.write_all(buf.as_bytes()).is_ok()
        {
            self.size += buf.len() as u64;
        }
        buf.clear();
    }

    /// What has been written until now.
    pub fn past(&self) -> Past {
        let mut paths = self.rotated();
        paths.reverse();
        paths.push(self.path.clone());
        let open = |p: PathBuf| {
            let f = File::open(p).ok()?;
            let len = f.metadata().ok()?.len();
            Some((f, len))
        };
        Past(paths.into_iter().filter_map(open).collect())
    }

    pub fn close(&mut self) {
        self.file = None;
    }
}

/// `logs --since` and `--until`: from and to this moment, both included. As `Chunk`'s times,
/// which compare as text; empty = no limit.
#[derive(Default)]
pub struct Window {
    since: String,
    until: String,
}

impl Window {
    /// Seconds since 1970 as the client sends them, with up to nine decimals. None, 0 and what
    /// is before 1970 (since) are no limit.
    pub fn parse(since: Option<&str>, until: Option<&str>) -> Result<Window, String> {
        let time = |name: &str, s: Option<&str>| {
            let s = s.unwrap_or("");
            let bad = |why: &str| {
                format!("invalid value for \"{name}\": invalid timestamp \"{s}\": invalid {why}")
            };
            let (secs, nanos) = s.split_once('.').unwrap_or((s, "0"));
            if s.is_empty() {
                return Ok(String::new());
            }
            let secs: i64 = secs.parse().map_err(|_| bad("seconds"))?;
            if nanos.is_empty() || nanos.len() > 9 || !nanos.bytes().all(|b| b.is_ascii_digit()) {
                return Err(bad("nanoseconds"));
            }
            let nanos: u32 = format!("{nanos:0<9}")
                .parse()
                .map_err(|_| bad("nanoseconds"))?;
            if (secs, nanos) == (0, 0) {
                return Ok(String::new());
            }
            // the last second of the year 9999: a longer year would not compare as text
            let d = Duration::new(secs.clamp(0, 253_402_300_799) as u64, nanos);
            Ok(crate::http::since_1970(d))
        };
        Ok(Window {
            since: time("since", since)?,
            until: time("until", until)?,
        })
    }

    pub fn has(&self, c: &Chunk) -> bool {
        c.2 >= self.since && !self.ends_before(c)
    }

    /// Nothing after `c` is wanted, and `c` is not either: `logs -f` ends here. A container that
    /// is silent keeps it open, as in docker.
    pub fn ends_before(&self, c: &Chunk) -> bool {
        !self.until.is_empty() && c.2 > self.until
    }
}

/// The log as it was: the files (oldest first) and how much of each.
#[derive(Default)]
pub struct Past(Vec<(File, u64)>);

impl Past {
    /// Its chunks in order; may be asked again.
    pub fn chunks(&self) -> impl Iterator<Item = Chunk> + '_ {
        self.0.iter().flat_map(|(f, len)| {
            let mut f: &File = f;
            let r = f
                .rewind()
                .ok()
                .map(|()| BufReader::new(io::Read::take(f, *len)));
            r.into_iter()
                .flat_map(BufRead::lines)
                .map_while(Result::ok)
                .filter_map(|l| {
                    let v: Value = serde_json::from_str(&l).ok()?;
                    let s = if v["stream"] == "stderr" { 2 } else { 1 };
                    let text = |k: &str| v[k].as_str().unwrap_or("").to_string();
                    Some((s, text("log").into_bytes(), text("time")))
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(opts: Value) -> Result<Limits, String> {
        Limits::parse(&json!({"Type": "json-file", "Config": opts}))
    }

    #[test]
    fn options() {
        let l = config(json!({"max-size": "10m", "max-file": "3"})).unwrap();
        assert_eq!((l.max_size, l.max_file), (Some(10_000_000), 3));
        assert_eq!(human_size("1.5 KiB"), Some(1500));
        assert_eq!(config(json!({})).unwrap().max_size, None);
        for bad in [
            json!({"max-size": "0"}),
            json!({"max-size": "much"}),
            json!({"max-file": "0"}),
            json!({"max-sise": "1m"}),
        ] {
            assert!(config(bad.clone()).is_err(), "{bad}");
        }
    }

    /// What docker 29 answered to the same questions.
    #[test]
    fn since_and_until() {
        let at = |t: &str| (1, Vec::new(), format!("2026-12-26T07:27:{t}Z"));
        let w = |s, u| Window::parse(Some(s), Some(u)).unwrap();
        let line = at("11.649579120");
        // both ends belong to it
        assert!(w("1798270031.649579120", "1798270031.649579120").has(&line));
        assert!(!w("1798270031.649579121", "").has(&line));
        assert!(!w("", "1798270031.649579119").has(&line));
        assert!(w("", "1798270031.649579119").ends_before(&line));
        // decimals, not a number of nanoseconds; none at all is the full second
        assert!(w("1798270031.6", "").has(&line) && !w("1798270031.7", "").has(&line));
        assert!(w("1798270031", "").has(&line) && !w("", "1798270031").has(&line));
        for (s, u) in [("0", "0"), ("", ""), ("-5", "0"), ("0.0", "99999999999999")] {
            assert!(w(s, u).has(&line) && !w(s, u).ends_before(&line), "{s} {u}");
        }
        assert!(!w("99999999999", "").has(&line));
        for bad in [
            "abc",
            "1.5x",
            "1.",
            "1.1234567890",
            "2026-12-26T07:27:11.6Z",
        ] {
            let e = Window::parse(Some(bad), None).err().unwrap();
            assert!(e.starts_with("invalid value for \"since\": invalid timestamp"));
        }
    }

    fn lines_of(r: std::ops::Range<u32>) -> String {
        r.map(|n| format!("line {n}\n")).collect()
    }

    #[test]
    fn rotation_keeps_the_newest_and_readers_theirs() {
        let dir = std::env::temp_dir().join(format!("wl-logfile-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for max_file in [1, 3] {
            let path = dir.join(format!("{max_file}-json.log"));
            let limits = Limits {
                max_size: Some(100),
                max_file,
            };
            let mut log = LogFile::open(path.clone(), limits).unwrap();
            let write = |log: &mut LogFile, n: u32| {
                log.write(&(1, format!("line {n}\n").into_bytes(), "t".into()))
            };
            let text = |p: &Past| -> String {
                p.chunks()
                    .map(|c| String::from_utf8(c.1).unwrap())
                    .collect()
            };

            // three lines to a file; one chunk may fill several
            (0..5).for_each(|n| write(&mut log, n));
            log.write(&(1, lines_of(5..10).into_bytes(), "t".into()));
            let kept = if max_file == 1 { 9..10 } else { 3..10 };
            let past = log.past();
            assert_eq!(text(&past), lines_of(kept.clone()), "{max_file}");
            // rotated away under the reader
            (10..30).for_each(|n| write(&mut log, n));
            assert_eq!(text(&past), lines_of(kept), "{max_file}");
            let kept = if max_file == 1 { 27..30 } else { 21..30 };
            assert_eq!(text(&log.past()), lines_of(kept), "{max_file}");
            assert!(!numbered(&path, max_file).exists());
        }
        let _ = fs::remove_dir_all(dir);
    }
}
