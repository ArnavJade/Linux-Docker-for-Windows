//! `docker run` image-config resolution, kept pure so it is unit-tested:
//! moby's merge() of Entrypoint/Cmd, the daemon's environment build
//! (CreateDaemonEnvironment + ReplaceOrAppendEnvValues) and runc's
//! GetExecUser (`User` / `--user` against the image's /etc/passwd and /etc/group).

use engine_syscalls::CAP_NAMES as CAPS;
use engine_syscalls::seccomp_profile::security_opts;

pub const DEFAULT_PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// argv of the container's first process. `user_ep` is `--entrypoint` (one word, not
/// split, like the docker CLI): a non-empty one replaces the image Entrypoint and drops
/// the image Cmd; `--entrypoint ""` only resets the Entrypoint.
pub fn merge_cmd(
    user_ep: Option<&str>,
    user_cmd: Vec<String>,
    img_ep: Vec<String>,
    img_cmd: Vec<String>,
) -> Vec<String> {
    match user_ep {
        Some(ep) if !ep.is_empty() => [vec![ep.to_string()], user_cmd].concat(),
        Some(_) if user_cmd.is_empty() => img_cmd,
        Some(_) => user_cmd,
        None if user_cmd.is_empty() => [img_ep, img_cmd].concat(),
        None => [img_ep, user_cmd].concat(),
    }
}

/// The container's capability set from `--cap-add`, `--cap-drop` and `--privileged`, as
/// Docker computes it (moby's TweakCapabilities).
pub fn cap_set(add: &[String], drop: &[String], privileged: bool) -> Result<u64, String> {
    const ALL: u64 = (1 << CAPS.len()) - 1;
    let set = |names: &[String]| {
        names.iter().try_fold((0u64, false), |(set, all), n| {
            let n = n.to_ascii_uppercase();
            let n = n.strip_prefix("CAP_").unwrap_or(&n);
            if n == "ALL" {
                return Ok((set, true));
            }
            let i = CAPS.iter().position(|c| *c == n);
            let i = i.ok_or_else(|| format!("unknown capability: {n}"))?;
            Ok::<_, String>((set | 1 << i, all))
        })
    };
    let ((add, add_all), (drop, drop_all)) = (set(add)?, set(drop)?);
    Ok(if privileged {
        ALL
    } else if add_all {
        ALL & !drop
    } else if drop_all {
        add
    } else {
        engine_syscalls::DOCKER_CAPS & !drop | add
    })
}

/// The process's confinement, from `--security-opt` and `--privileged`.
#[derive(Debug, Default, PartialEq)]
pub struct Security {
    /// Docker's default seccomp profile.
    pub confined: bool,
    /// The file of a custom one.
    pub profile: Option<String>,
    /// execve gives nothing: no set-user-ID.
    pub no_new_privileges: bool,
}

pub fn security(opts: &[String], privileged: bool) -> Result<Security, String> {
    let o = security_opts(opts.iter().map(String::as_str))?;
    Ok(Security {
        confined: match o.seccomp {
            Some(s) => s == "builtin",
            None => !privileged,
        },
        profile: o
            .seccomp
            .filter(|s| !matches!(*s, "builtin" | "unconfined"))
            .map(String::from),
        no_new_privileges: o.no_new_privileges,
    })
}

fn key(e: &str) -> &str {
    e.split_once('=').map_or(e, |(k, _)| k)
}

/// moby ReplaceOrAppendEnvValues: same key replaces in place (first position, last
/// value wins); an override without '=' deletes the key.
pub fn replace_or_append(env: &mut Vec<String>, over: &[String]) {
    for o in over {
        match env.iter().position(|e| key(e) == key(o)) {
            Some(i) if o.contains('=') => env[i] = o.clone(),
            Some(i) => {
                env.remove(i);
            }
            None if o.contains('=') => env.push(o.clone()),
            None => {}
        }
    }
}

/// The configured environment (moby `Config.Env`): `-e` values, then image values the
/// user did not set.
pub fn env_base(
    image_env: &[String],
    user_env: &[String],
    host: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut conf: Vec<String> = user_env
        .iter()
        .map(|e| match (e.contains('='), host(e)) {
            (false, Some(v)) => format!("{e}={v}"),
            _ => e.clone(),
        })
        .collect();
    let user = conf.len();
    for i in image_env {
        if !conf[..user].iter().any(|u| key(u) == key(i)) {
            conf.push(i.clone());
        }
    }
    conf
}

/// The container's environment. `user_env` are the `-e` values in order; `-e KEY`
/// takes the host's value (or, if unset, removes KEY like the docker CLI/daemon do).
pub fn build_env(
    image_env: &[String],
    user_env: &[String],
    host: impl Fn(&str) -> Option<String>,
    hostname: &str,
    tty: bool,
    home: &str,
) -> Vec<String> {
    let conf = env_base(image_env, user_env, host);
    let mut env = vec![DEFAULT_PATH.to_string(), format!("HOSTNAME={hostname}")];
    if tty {
        env.push("TERM=xterm".into());
    }
    replace_or_append(&mut env, &conf);
    // runc: HOME from the exec user's passwd entry when the config has none
    if !env.iter().any(|e| key(e) == "HOME") {
        env.push(format!("HOME={home}"));
    }
    env
}

#[derive(Debug, PartialEq)]
pub struct ExecUser {
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    /// setgroups() list: primary gid first, then /etc/group memberships.
    pub groups: Vec<u32>,
}

/// runc's GetExecUser: `spec` is "", "name", "uid", "name:group" or "uid:gid";
/// `passwd`/`group` are the image's files (None = missing).
pub fn resolve_user(
    spec: &str,
    passwd: Option<&str>,
    group: Option<&str>,
) -> Result<ExecUser, String> {
    let (u_arg, g_arg) = spec.split_once(':').unwrap_or((spec, ""));
    let rows = |f: Option<&str>| -> Vec<Vec<String>> {
        f.unwrap_or("")
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|l| l.split(':').map(String::from).collect())
            .collect()
    };
    let num = |s: &str| s.parse::<u32>().ok();
    let field = |r: &[String], i: usize| r.get(i).cloned().unwrap_or_default();
    let pw = rows(passwd).into_iter().find(|r| {
        if u_arg.is_empty() {
            num(&field(r, 2)) == Some(0)
        } else {
            field(r, 0) == u_arg || field(r, 2) == u_arg
        }
    });
    let mut u = ExecUser {
        uid: 0,
        gid: 0,
        home: "/".into(),
        groups: Vec::new(),
    };
    let mut name = String::new();
    if let Some(r) = &pw {
        name = field(r, 0);
        u.uid = num(&field(r, 2)).ok_or("bad passwd entry")?;
        u.gid = num(&field(r, 3)).ok_or("bad passwd entry")?;
        u.home = field(r, 5);
    } else if !u_arg.is_empty() {
        u.uid = num(u_arg).ok_or_else(|| {
            format!("unable to find user {u_arg}: no matching entries in passwd file")
        })?;
    }
    let mut sgids = Vec::new();
    if !g_arg.is_empty() || pw.is_some() {
        let gs: Vec<u32> = rows(group)
            .iter()
            .filter(|r| {
                if g_arg.is_empty() {
                    field(r, 3).split(',').any(|m| m == name)
                } else {
                    field(r, 0) == g_arg || field(r, 2) == g_arg
                }
            })
            .filter_map(|r| num(&field(r, 2)))
            .collect();
        if g_arg.is_empty() {
            sgids = gs;
        } else {
            u.gid = gs.first().copied().or_else(|| num(g_arg)).ok_or_else(|| {
                format!("unable to find group {g_arg}: no matching entries in group file")
            })?;
        }
    }
    // Docker (since the CVE-2022-36109 fix) passes the primary gid as an additional gid.
    u.groups.push(u.gid);
    for g in sgids {
        if !u.groups.contains(&g) {
            u.groups.push(g);
        }
    }
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn capability_sets_follow_docker() {
        let set = |add: &[&str], drop: &[&str], p| cap_set(&v(add), &v(drop), p);
        let default = engine_syscalls::DOCKER_CAPS;
        assert_eq!(set(&[], &[], false), Ok(default));
        assert_eq!(
            set(&["sys_admin"], &["CAP_CHOWN"], false),
            Ok(default & !1 | 1 << 21)
        );
        assert_eq!(set(&["CAP_KILL"], &["all"], false), Ok(1 << 5));
        assert_eq!(set(&["ALL"], &["CHOWN"], false), Ok((1 << 41) - 2));
        assert_eq!(set(&[], &["ALL"], true), Ok((1 << 41) - 1));
        assert!(set(&["NOPE"], &[], false).is_err());
    }

    #[test]
    fn security_opt_and_privileged_choose_the_profile() {
        let of = |o: &[&str], p| security(&v(o), p).unwrap();
        let is = |confined, profile: Option<&str>| Security {
            confined,
            profile: profile.map(String::from),
            no_new_privileges: false,
        };
        assert_eq!(of(&[], false), is(true, None));
        assert_eq!(of(&["seccomp:unconfined"], false), is(false, None));
        assert_eq!(of(&[], true), is(false, None));
        assert_eq!(of(&["seccomp=builtin"], true), is(true, None));
        assert_eq!(
            of(&[r"seccomp=C:\p.json"], true),
            is(false, Some(r"C:\p.json"))
        );
        assert!(of(&["no-new-privileges"], false).no_new_privileges);
        assert!(security(&v(&["seccomp"]), false).is_err());
    }

    #[test]
    fn cmd_merge_follows_moby() {
        let ep = v(&["/docker-entrypoint.sh"]);
        let cmd = v(&["postgres"]);
        assert_eq!(
            merge_cmd(None, vec![], ep.clone(), cmd.clone()),
            v(&["/docker-entrypoint.sh", "postgres"])
        );
        assert_eq!(
            merge_cmd(None, v(&["sh"]), ep.clone(), cmd.clone()),
            v(&["/docker-entrypoint.sh", "sh"])
        );
        // --entrypoint X drops the image Cmd
        assert_eq!(
            merge_cmd(Some("id"), vec![], ep.clone(), cmd.clone()),
            v(&["id"])
        );
        assert_eq!(
            merge_cmd(Some("ls"), v(&["-l", "/"]), ep.clone(), cmd.clone()),
            v(&["ls", "-l", "/"])
        );
        // --entrypoint "" keeps the image Cmd
        assert_eq!(merge_cmd(Some(""), vec![], ep.clone(), cmd.clone()), cmd);
        assert_eq!(merge_cmd(Some(""), v(&["sh"]), ep, cmd), v(&["sh"]));
        assert!(merge_cmd(None, vec![], vec![], vec![]).is_empty());
    }

    #[test]
    fn env_order_and_dedup() {
        let img = v(&["PATH=/opt/bin:/usr/bin", "LANG=C.UTF-8", "A=img"]);
        let host = |k: &str| (k == "HOSTVAR").then(|| "h".to_string());
        let e = build_env(
            &img,
            &v(&["A=1", "B=2", "A=3", "HOSTVAR", "LANG"]),
            host,
            "abc",
            false,
            "/root",
        );
        assert_eq!(
            e,
            v(&[
                "PATH=/opt/bin:/usr/bin",
                "HOSTNAME=abc",
                "A=3",
                "B=2",
                "HOSTVAR=h",
                "HOME=/root"
            ])
        );
        let e = build_env(&[], &v(&["HOME=/x", "UNSET"]), |_| None, "h", true, "/root");
        assert_eq!(e, v(&[DEFAULT_PATH, "HOSTNAME=h", "TERM=xterm", "HOME=/x"]));
    }

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\nbin:x:1:1:bin:/bin:/sbin/nologin\n\
                          postgres:x:70:70::/var/lib/postgresql:/bin/sh\n";
    const GROUP: &str = "root:x:0:root\nbin:x:1:root,bin,daemon\nwheel:x:10:root\n\
                         postgres:x:70:\nusers:x:100:games,postgres\n";

    #[test]
    fn user_resolution() {
        let r = |s| resolve_user(s, Some(PASSWD), Some(GROUP));
        let ok = |uid, gid, home: &str, groups: &[u32]| {
            Ok(ExecUser {
                uid,
                gid,
                home: home.into(),
                groups: groups.to_vec(),
            })
        };
        assert_eq!(r(""), ok(0, 0, "/root", &[0, 1, 10]));
        assert_eq!(r("root"), ok(0, 0, "/root", &[0, 1, 10]));
        assert_eq!(r("postgres"), ok(70, 70, "/var/lib/postgresql", &[70, 100]));
        assert_eq!(r("70"), ok(70, 70, "/var/lib/postgresql", &[70, 100]));
        // explicit group: no supplementary groups from /etc/group
        assert_eq!(r("postgres:bin"), ok(70, 1, "/var/lib/postgresql", &[1]));
        assert_eq!(r("1000:1000"), ok(1000, 1000, "/", &[1000]));
        assert_eq!(r("1000"), ok(1000, 0, "/", &[0]));
        assert_eq!(r("1000:wheel"), ok(1000, 10, "/", &[10]));
        assert!(
            r("nobody")
                .unwrap_err()
                .contains("unable to find user nobody")
        );
        assert!(
            r("0:nogroup")
                .unwrap_err()
                .contains("unable to find group nogroup")
        );
        // no passwd/group files: numeric ids still work
        assert_eq!(resolve_user("5:6", None, None), ok(5, 6, "/", &[6]));
        assert_eq!(resolve_user("", None, None), ok(0, 0, "/", &[0]));
    }
}
