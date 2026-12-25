//! `--security-opt seccomp=FILE`: Docker's profile format (moby profiles/seccomp), made into
//! a table by x86-64 syscall number (arm64 calls are looked up by their x86-64 number).
use serde_json::{Map, Value};
use std::collections::HashMap;

/// What `--security-opt` asks for, as moby's parseSecurityOpt reads it.
#[derive(Debug, Default, PartialEq)]
pub struct SecurityOpts<'a> {
    /// `unconfined`, `builtin`, or a custom profile (the CLI: its file; the API: its text).
    pub seccomp: Option<&'a str>,
    pub no_new_privileges: bool,
}

pub fn security_opts<'a>(
    opts: impl IntoIterator<Item = &'a str>,
) -> Result<SecurityOpts<'a>, String> {
    let mut o = SecurityOpts::default();
    for opt in opts {
        let bad = || format!("invalid --security-opt: \"{opt}\"");
        match opt {
            "no-new-privileges" => o.no_new_privileges = true,
            "disable" => {} // SELinux labels
            _ => match opt.split_once('=').or_else(|| opt.split_once(':')) {
                Some(("seccomp", v)) if !v.is_empty() => o.seccomp = Some(v),
                Some(("no-new-privileges", v)) => {
                    o.no_new_privileges = v.parse().map_err(|_| bad())?;
                }
                // there is no SELinux, AppArmor or masked /proc here
                Some(("label" | "apparmor" | "systempaths", _)) => {}
                _ => return Err(bad()),
            },
        }
    }
    Ok(o)
}

const KILL_PROCESS: u32 = 0x8000_0000;
const KILL_THREAD: u32 = 0;
const TRAP: u32 = 0x0003_0000;
const ERRNO: u32 = 0x0005_0000;
const TRACE: u32 = 0x7ff0_0000;
const LOG: u32 = 0x7ffc_0000;
pub(crate) const ALLOW: u32 = 0x7fff_0000;
/// One past the largest syscall number.
const CALLS: usize = 463;

pub struct Profile {
    default: u32,
    /// By number; calls with no rule get `default`.
    rules: Vec<Vec<Rule>>,
}

struct Rule {
    ret: u32,
    /// All must hold.
    args: Vec<Cmp>,
}

#[derive(Clone, Copy)]
struct Cmp {
    index: usize,
    op: Op,
    value: u64,
    two: u64,
}

#[derive(Clone, Copy)]
enum Op {
    Ne,
    Lt,
    Le,
    Eq,
    Ge,
    Gt,
    MaskedEq,
}

impl Cmp {
    fn holds(&self, args: &[u64; 6]) -> bool {
        let a = args[self.index];
        match self.op {
            Op::Ne => a != self.value,
            Op::Lt => a < self.value,
            Op::Le => a <= self.value,
            Op::Eq => a == self.value,
            Op::Ge => a >= self.value,
            Op::Gt => a > self.value,
            Op::MaskedEq => a & self.value == self.two,
        }
    }
}

/// The object `v`, refusing keys that are not in `known`.
fn object<'a>(v: &'a Value, what: &str, known: &[&str]) -> Result<&'a Map<String, Value>, String> {
    let o = v.as_object().ok_or(format!("{what} is not an object"))?;
    match o.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => Err(format!("unknown key \"{k}\" in {what}")),
        None => Ok(o),
    }
}

/// An array, or nothing for an absent key or null.
fn list<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a [Value], String> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(&[]),
        Some(Value::Array(a)) => Ok(a),
        Some(_) => Err(format!("\"{k}\" is not an array")),
    }
}

fn strings<'a>(o: &'a Map<String, Value>, k: &str) -> Result<Vec<&'a str>, String> {
    let s = |v: &'a Value| v.as_str().ok_or(format!("\"{k}\" holds a non-string"));
    list(o, k)?.iter().map(s).collect()
}

fn number(o: &Map<String, Value>, k: &str) -> Result<Option<u64>, String> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .ok_or(format!("\"{k}\" is not a number")),
    }
}

fn text<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a str, String> {
    match o.get(k) {
        None | Some(Value::Null) => Ok(""),
        Some(v) => v.as_str().ok_or(format!("\"{k}\" is not a string")),
    }
}

fn action(name: &str, errno: Option<u64>) -> Result<u32, String> {
    let data = errno.unwrap_or(1).min(4095) as u32; // EPERM, as runc
    Ok(match name {
        "SCMP_ACT_ALLOW" => ALLOW,
        "SCMP_ACT_LOG" => LOG,
        "SCMP_ACT_ERRNO" => ERRNO | data,
        "SCMP_ACT_TRACE" => TRACE | data,
        "SCMP_ACT_TRAP" => TRAP,
        "SCMP_ACT_KILL" | "SCMP_ACT_KILL_THREAD" => KILL_THREAD,
        "SCMP_ACT_KILL_PROCESS" => KILL_PROCESS,
        _ => return Err(format!("unsupported seccomp action \"{name}\"")),
    })
}

/// "4.8" as a comparable number; 0 for none.
fn kernel(v: &str) -> Result<u32, String> {
    if v.is_empty() {
        return Ok(0);
    }
    let bad = || format!("invalid kernel version: {v}, expected \"<kernel>.<major>\"");
    let (a, b) = v.split_once('.').ok_or_else(bad)?;
    let n = |s: &str| s.parse::<u8>().map(u32::from).map_err(|_| bad());
    Ok(n(a)? << 8 | n(b)?)
}

/// Whether the `includes` / `excludes` filter of a rule keeps it (moby's setupSeccomp).
fn applies(rule: &Map<String, Value>, caps: u64) -> Result<bool, String> {
    // shortcut: linux/arm64 containers count as amd64 too; only rules with `arches` see it
    let arch = "amd64";
    let mut ours = crate::procfs::OSRELEASE.split(['.', '-']);
    let mut part = || ours.next().and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
    let ours = part() << 8 | part();
    let has = |c: &str| {
        let bit = crate::CAP_NAMES
            .iter()
            .position(|n| c.strip_prefix("CAP_") == Some(n));
        bit.is_some_and(|b| caps & (1 << b) != 0)
    };
    let mut keep = true;
    for (key, include) in [("includes", true), ("excludes", false)] {
        let Some(f) = rule.get(key).filter(|v| !v.is_null()) else {
            continue;
        };
        let f = object(f, key, &["caps", "arches", "minKernel"])?;
        let (arches, need) = (strings(f, "arches")?, strings(f, "caps")?);
        let min = kernel(text(f, "minKernel")?)?;
        keep &= if include {
            (arches.is_empty() || arches.contains(&arch))
                && need.iter().all(|c| has(c))
                && ours >= min
        } else {
            !arches.contains(&arch) && !need.iter().any(|c| has(c)) && (min == 0 || ours < min)
        };
    }
    Ok(keep)
}

impl Profile {
    /// The profile `json` for a container with the capabilities `caps`. None: a profile that
    /// says nothing, which Docker takes as unconfined.
    pub fn parse(json: &str, caps: u64) -> Result<Option<Profile>, String> {
        let v: Value = serde_json::from_str(json).map_err(|e| e.to_string())?;
        const TOP: [&str; 10] = [
            "defaultAction",
            "defaultErrnoRet",
            "defaultErrno",
            "architectures",
            "archMap",
            "flags",
            "listenerPath",
            "listenerMetadata",
            "syscalls",
            "comment",
        ];
        let top = object(&v, "the profile", &TOP)?;
        let (default, calls) = (text(top, "defaultAction")?, list(top, "syscalls")?);
        if default.is_empty() && calls.is_empty() {
            return Ok(None);
        }
        if !list(top, "architectures")?.is_empty() && !list(top, "archMap")?.is_empty() {
            return Err("both 'architectures' and 'archMap' are specified in the seccomp profile, use either 'architectures' or 'archMap'".into());
        }
        for a in list(top, "archMap")? {
            object(a, "archMap", &["architecture", "subArchitectures"])?;
        }
        let default = action(default, number(top, "defaultErrnoRet")?)?;
        let numbers: HashMap<&str, usize> = (0..CALLS)
            .filter_map(|n| Some((engine_abi::sysno::name(n as u64)?, n)))
            .collect();
        let mut rules: Vec<Vec<Rule>> = (0..CALLS).map(|_| Vec::new()).collect();
        const RULE: [&str; 9] = [
            "names", "name", "action", "errnoRet", "errno", "args", "comment", "includes",
            "excludes",
        ];
        for c in calls {
            let c = object(c, "a syscall rule", &RULE)?;
            let mut names = strings(c, "names")?;
            let one = text(c, "name")?;
            if !one.is_empty() {
                if !names.is_empty() {
                    return Err("both 'name' and 'names' are specified in the seccomp profile, use either 'name' or 'names'".into());
                }
                names.push(one);
            }
            let ret = action(text(c, "action")?, number(c, "errnoRet")?)?;
            let mut args = Vec::new();
            for a in list(c, "args")? {
                let a = object(a, "args", &["index", "value", "valueTwo", "op"])?;
                let op = match text(a, "op")? {
                    "SCMP_CMP_NE" => Op::Ne,
                    "SCMP_CMP_LT" => Op::Lt,
                    "SCMP_CMP_LE" => Op::Le,
                    "SCMP_CMP_EQ" => Op::Eq,
                    "SCMP_CMP_GE" => Op::Ge,
                    "SCMP_CMP_GT" => Op::Gt,
                    "SCMP_CMP_MASKED_EQ" => Op::MaskedEq,
                    o => return Err(format!("unsupported seccomp operator \"{o}\"")),
                };
                let index = number(a, "index")?.unwrap_or(0);
                if index > 5 {
                    return Err(format!("syscall argument index {index} is out of range"));
                }
                args.push(Cmp {
                    index: index as usize,
                    op,
                    value: number(a, "value")?.unwrap_or(0),
                    two: number(a, "valueTwo")?.unwrap_or(0),
                });
            }
            // like runc: a rule that says what the default says adds nothing
            if !applies(c, caps)? || ret == default {
                continue;
            }
            // runc: conditions on the same argument twice mean "any of them"
            let twice = (1..args.len()).any(|i| args[..i].iter().any(|a| a.index == args[i].index));
            let groups: Vec<Vec<Cmp>> = if twice {
                args.into_iter().map(|a| vec![a]).collect()
            } else {
                vec![args]
            };
            // names that x86-64 does not have (stat64, ...) are left out, as libseccomp does
            let calls: Vec<usize> = names
                .iter()
                .filter_map(|n| numbers.get(n).copied())
                .collect();
            for args in groups {
                for &n in &calls {
                    let args = args.clone();
                    // a rule without conditions goes before those with some
                    let at = if args.is_empty() { 0 } else { rules[n].len() };
                    rules[n].insert(at, Rule { ret, args });
                }
            }
        }
        Ok(Some(Profile { default, rules }))
    }

    /// The seccomp return value for call `x86`.
    pub(crate) fn ret(&self, x86: u64, args: &[u64; 6]) -> u32 {
        let rules = usize::try_from(x86).ok().and_then(|n| self.rules.get(n));
        let rule = rules
            .into_iter()
            .flatten()
            .find(|r| r.args.iter().all(|c| c.holds(args)));
        rule.map_or(self.default, |r| r.ret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = r#"{"defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": 38,
        "archMap": [{"architecture": "SCMP_ARCH_X86_64", "subArchitectures": null}],
        "syscalls": [
            {"names": ["read", "stat64"], "action": "SCMP_ACT_ALLOW"},
            {"name": "personality", "action": "SCMP_ACT_ALLOW",
             "args": [{"index": 0, "value": 8, "op": "SCMP_CMP_EQ"},
                      {"index": 0, "value": 0, "op": "SCMP_CMP_EQ"}]},
            {"names": ["clone"], "action": "SCMP_ACT_ALLOW",
             "args": [{"index": 0, "value": 2114060288, "op": "SCMP_CMP_MASKED_EQ"}],
             "excludes": {"caps": ["CAP_SYS_ADMIN"]}},
            {"names": ["clone", "mount"], "action": "SCMP_ACT_ALLOW",
             "includes": {"caps": ["CAP_SYS_ADMIN"], "minKernel": "4.8"}},
            {"names": ["ptrace"], "action": "SCMP_ACT_KILL_PROCESS",
             "includes": {"arches": ["s390"]}},
            {"names": ["uname"], "action": "SCMP_ACT_ERRNO"}
        ]}"#;

    fn parse(json: &str, caps: u64) -> Result<Option<Profile>, String> {
        Profile::parse(json, caps)
    }

    #[test]
    fn rules_follow_arguments_and_capabilities() {
        let p = parse(PROFILE, 0).unwrap().unwrap();
        let ret = |p: &Profile, nr, a0| p.ret(nr, &[a0, 0, 0, 0, 0, 0]);
        assert_eq!(ret(&p, 0, 0), ALLOW);
        assert_eq!(ret(&p, 1, 0), ERRNO | 38);
        assert_eq!((ret(&p, 135, 8), ret(&p, 135, 0)), (ALLOW, ALLOW));
        assert_eq!(ret(&p, 135, 9), ERRNO | 38);
        assert_eq!(ret(&p, 56, 0x11), ALLOW);
        assert_eq!(ret(&p, 56, 0x1000_0011), ERRNO | 38); // CLONE_NEWUSER
        assert_eq!(ret(&p, 165, 0), ERRNO | 38);
        assert_eq!(ret(&p, 101, 0), ERRNO | 38); // another arch's rule
        assert_eq!(ret(&p, 63, 0), ERRNO | 1); // errnoRet: EPERM unless said
        assert_eq!(ret(&p, u64::MAX, 0), ERRNO | 38);
        let admin = parse(PROFILE, 1 << 21).unwrap().unwrap();
        assert_eq!(ret(&admin, 56, 0x1000_0011), ALLOW);
        assert_eq!(ret(&admin, 165, 0), ALLOW);
    }

    #[test]
    fn security_options() {
        let of = |o: &[&'static str]| security_opts(o.iter().copied());
        assert_eq!(of(&[]), Ok(SecurityOpts::default()));
        let both = of(&["seccomp:unconfined", "no-new-privileges", "apparmor=x"]).unwrap();
        assert_eq!(
            (both.seccomp, both.no_new_privileges),
            (Some("unconfined"), true)
        );
        // the text of a profile, as the API gets it
        let json = r#"seccomp={"defaultAction":"SCMP_ACT_ALLOW"}"#;
        assert_eq!(of(&[json]).unwrap().seccomp, Some(&json[8..]));
        assert!(!of(&["no-new-privileges=false"]).unwrap().no_new_privileges);
        for bad in ["seccomp", "seccomp=", "no-new-privileges=2", "what=ever"] {
            assert!(of(&[bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_is_refused() {
        for (json, why) in [
            (
                r#"{"defaultAction": "SCMP_ACT_ALLOW", "syscals": []}"#,
                "unknown key \"syscals\"",
            ),
            (
                r#"{"defaultAction": "allow"}"#,
                "unsupported seccomp action",
            ),
            (
                r#"{"defaultAction": "SCMP_ACT_ALLOW",
                    "syscalls": [{"names": ["read"], "action": "SCMP_ACT_NOTIFY"}]}"#,
                "unsupported seccomp action",
            ),
            (
                r#"{"syscalls": [{"names": [], "action": "SCMP_ACT_ALLOW"}]}"#,
                "action",
            ),
            ("[]", "not an object"),
        ] {
            let e = parse(json, 0).err().expect(json);
            assert!(e.contains(why), "{e}");
        }
        assert!(parse("{}", 0).unwrap().is_none());
    }
}
