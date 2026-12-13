//! Exercise the real setup wizard and both proxy protocols inside a disposable systemd container.
#[cfg(target_os = "linux")]
mod scenarios;
#[cfg(target_os = "linux")]
mod support;
#[cfg(target_os = "linux")]
mod wizard;

#[cfg(target_os = "linux")]
fn main() -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    use std::{env, fs, path::Path};

    ensure!(
        env::var("PROXYWATCH_HANDOFF_TEST").as_deref() == Ok("1")
            && Path::new("/.dockerenv").is_file()
            && nix::unistd::geteuid().is_root()
            && fs::read_to_string("/proc/1/comm")?.trim() == "systemd",
        "Run this test in the disposable container from tests/handoff-linux.sh"
    );
    let mut interfaces = Vec::new();
    for entry in fs::read_dir("/sys/class/net")? {
        let entry = entry?;
        if !entry.path().is_dir() {
            continue;
        }
        let flags = fs::read_to_string(entry.path().join("flags"))?;
        if u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)? & 1 != 0 {
            interfaces.push(entry.file_name());
        }
    }
    ensure!(
        interfaces == ["lo"],
        "The test requires a loopback-only network"
    );

    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["serve-boot"] {
        return support::serve_boot();
    }
    if args == ["verify-boot"] {
        return scenarios::verify_boot();
    }
    const ALL: &[&str] = &[
        "busy",
        "foreign",
        "extra",
        "probe-failure",
        "late-client",
        "success",
        "rollback",
        "restore-failed",
        "foreground",
        "manager-change",
        "system-handover",
        "system-first-save",
        "system-saved",
        "saved-busy",
        "saved-foreign",
        "saved-changed",
        "saved-restricted",
        "saved-new-ports",
        "system-permanent-dependent",
        "system-permanent-rollback",
        "system-permanent-failed",
        "system-permanent",
    ];
    let mut names = if args.is_empty() {
        ALL.to_vec()
    } else {
        args.iter().map(String::as_str).collect()
    };
    for name in &names {
        ensure!(ALL.contains(name), "Unknown scenario: {name}");
    }
    // The host wrapper reboots the container after permanent takeover.
    names.sort_by_key(|name| *name == "system-permanent");
    let _fixtures = support::Fixtures::start().context("Start loopback fixtures")?;
    for name in names {
        if name.starts_with("system-permanent") {
            scenarios::permanent(name)
        } else {
            scenarios::scenario(name)
        }
        .with_context(|| format!("Scenario {name}"))?;
        println!("PASS {name}");
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() -> anyhow::Result<()> {
    anyhow::bail!("Run this Linux integration test with tests/handoff-linux.sh")
}
