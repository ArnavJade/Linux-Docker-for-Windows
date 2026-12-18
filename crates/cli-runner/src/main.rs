mod crash;
use clap::{Parser, Subcommand};
use engine_vfs::overlay::{Resolved, split};
use engine_vfs::{Store, load_image, mount_container};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "winlinux",
    about = "Run Linux containers natively on Windows (no VM)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Pull an image (linux/amd64) from a registry
    Pull { image: String },
    /// List pulled images
    Images,
    /// List a directory (or show a file) inside an image's merged filesystem
    InspectFs {
        image: String,
        #[arg(default_value = "/")]
        path: String,
    },
}

fn mode_str(mode: u32) -> String {
    let t = match mode & 0o170000 {
        0o040000 => 'd',
        0o120000 => 'l',
        0o020000 => 'c',
        0o060000 => 'b',
        0o010000 => 'p',
        0o140000 => 's',
        _ => '-',
    };
    let mut s = String::from(t);
    for (i, c) in "rwxrwxrwx".chars().enumerate() {
        s.push(if mode & (0o400 >> i) != 0 { c } else { '-' });
    }
    s
}

fn run(cli: Cli) -> Result<(), String> {
    let store = Store::open_default().map_err(|e| e.to_string())?;
    match cli.cmd {
        Cmd::Pull { image } => {
            let rec = engine_vfs::registry::pull(&store, &image, &mut |m| eprintln!("{m}"))
                .map_err(|e| e.to_string())?;
            println!(
                "pulled {} ({})",
                rec["name"].as_str().unwrap_or("?"),
                rec["manifest_digest"].as_str().unwrap_or("?")
            );
        }
        Cmd::Images => {
            for i in engine_vfs::list_images(&store).map_err(|e| e.to_string())? {
                println!("{i}");
            }
        }
        Cmd::InspectFs { image, path } => {
            let rec = load_image(&store, &image).map_err(|e| e.to_string())?;
            let o = mount_container(&store, &rec, "_inspect").map_err(|e| e.to_string())?;
            let (comps, node) = match o
                .resolve(&[], path.as_bytes(), true, &|_| false)
                .map_err(|e| format!("errno {e}"))?
            {
                Resolved::Found { comps, node } => (comps, node),
                _ => return Err(format!("{path}: not found")),
            };
            let entries = if node.inode.is_dir() {
                o.readdir(&node).map_err(|e| format!("errno {e}"))?
            } else {
                vec![(comps.last().cloned().unwrap_or_default(), node)]
            };
            for (name, n) in entries {
                let i = &n.inode;
                let tgt = o
                    .read_link(&n)
                    .map(|t| format!(" -> {}", String::from_utf8_lossy(&t)))
                    .unwrap_or_default();
                println!(
                    "{} {:>3} {:>5} {:>5} {:>9} {}{}",
                    mode_str(i.mode),
                    i.nlink,
                    i.uid,
                    i.gid,
                    o.size_of(&n),
                    String::from_utf8_lossy(&name),
                    tgt
                );
            }
            let _ = split; // re-exported helper kept for path tooling
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    crash::install();
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("winlinux: {e}");
            ExitCode::FAILURE
        }
    }
}
