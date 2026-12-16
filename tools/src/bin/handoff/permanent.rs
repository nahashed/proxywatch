use super::*;
use std::os::unix::fs::symlink;

const FRAGMENT: &str = "/usr/local/lib/systemd/system/proxywatch.service";
const DEPENDENT: &str = "/etc/systemd/system/handoff-client.service";
const BOOT_LINK: &str = "/etc/systemd/system/handoff-unused.target.wants/xray.service";

pub fn permanent(name: &str) -> Result<()> {
    reset()?;
    run(&["systemctl", "stop", USER])?;
    run(&[
        "install",
        "-Dm644",
        "/fixture/proxywatch-system.service",
        FRAGMENT,
    ])?;
    run(&["systemctl", "daemon-reload"])?;
    let dependent = name == "system-permanent-dependent";
    let http_only = name == "system-permanent";
    let boot_rollback = name == "system-permanent-rollback";
    start_legacy(Legacy {
        http_only,
        http_timeout: (dependent || http_only).then_some(300),
        ..Default::default()
    })?;
    let old_files = legacy_files()?;
    let saved = save_settings("Saved installation", Some(2))?;

    if dependent {
        fs::write(
            DEPENDENT,
            "[Unit]\nWants=xray.service\nAfter=xray.service\n[Service]\nType=oneshot\nExecStart=/bin/true\nRemainAfterExit=yes\n",
        )?;
        run(&["systemctl", "daemon-reload"])?;
        run(&["systemctl", "start", "handoff-client.service"])?;
    } else if boot_rollback {
        // A second administrator-owned enablement link survives the reload.
        fs::create_dir_all(Path::new(BOOT_LINK).parent().unwrap())?;
        symlink(UNIT, BOOT_LINK)?;
    } else if name == "system-permanent-failed" {
        run(&["systemctl", "--no-block", "enable", "--now", PROXY])?;
        wait_start_limit()?;
        ensure!(!status(&["systemctl", "start", PROXY])?.success());
    } else {
        run(&["systemctl", "--no-block", "start", PROXY])?;
        wait_restart()?;
        ensure!(enabled(PROXY, false)? == "disabled");
    }

    {
        let _upstream = Upstream::start()?;
        let mut wizard = Wizard::new(false)?;
        wizard.saved_handover()?;
        if dependent {
            wizard.wait("Another systemd unit can start xray.service.")?;
            wizard.wait(CONFIRM)?;
            wizard.send("\r")?;
            ensure!(enabled(XRAY_UNIT, false)? == "enabled" && active(XRAY_UNIT, false)?);
            ensure!(!active(PROXY, false)? && fs::read_to_string(settings_file())? == saved);
            traffic("direct")?;
        } else {
            wizard.choose(DURATION, "j\r")?;
            wizard.wait("Transfer these ports to Proxywatch permanently")?;
            ensure!(enabled(XRAY_UNIT, false)? == "enabled" && active(XRAY_UNIT, false)?);
            wizard.send("k\r")?;
            if boot_rollback {
                wizard.wait_for("The change to boot settings failed.", 75)?;
                ensure!(enabled(PROXY, false)? == "disabled");
                ensure!(enabled(XRAY_UNIT, false)? == "enabled" && active(XRAY_UNIT, false)?);
                ensure!(fs::read_to_string(settings_file())? == saved);
                ensure!(fs::read_link(BOOT_LINK)? == Path::new(UNIT));
                traffic("direct")?;
            } else {
                wizard.wait_for("The Proxywatch system service is running", 75)?;
                assert_permanent_services()?;
                traffic("upstream")?;
            }
        }
        ensure!(legacy_files()? == old_files, "legacy files changed");
    }
    if dependent {
        run(&["systemctl", "stop", "handoff-client.service"])?;
        fs::remove_file(DEPENDENT)?;
    }
    if boot_rollback {
        fs::remove_file(BOOT_LINK)?;
    }
    if name == "system-permanent" {
        // Mark the current boot so the wrapper can verify a new systemd invocation.
        let executable = std::env::current_exe()?;
        fs::write(
            "/etc/systemd/system/handoff-fixture.service",
            format!(
                "[Unit]\nBefore=proxywatch.service\n[Service]\nType=notify\nNotifyAccess=all\nEnvironment=PROXYWATCH_HANDOFF_TEST=1\nExecStart={} serve-boot\n[Install]\nWantedBy=multi-user.target\n",
                executable.display()
            ),
        )?;
        run(&["systemctl", "daemon-reload"])?;
        run(&["systemctl", "enable", "handoff-fixture.service"])?;
        fs::write(
            Path::new(BOOT).join("previous-invocation"),
            property_of(PROXY, "InvocationID")?,
        )?;
    } else {
        run(&["systemctl", "disable", "--now", PROXY])?;
        fs::remove_file(FRAGMENT)?;
        run(&["systemctl", "daemon-reload"])?;
        run(&["systemctl", "start", USER])?;
    }
    Ok(())
}

fn assert_permanent_services() -> Result<()> {
    ensure!(enabled(PROXY, false)? == "enabled" && active(PROXY, false)?);
    ensure!(enabled(XRAY_UNIT, false)? == "disabled" && !active(XRAY_UNIT, false)?);
    Ok(())
}

pub fn verify_boot() -> Result<()> {
    let previous = fs::read_to_string(Path::new(BOOT).join("previous-invocation"))?;
    let current = property_of(PROXY, "InvocationID")?;
    ensure!(
        !current.is_empty() && current != previous,
        "missing new service invocation"
    );
    assert_permanent_services()?;
    ensure!(!active(USER, false)?);
    traffic("upstream")?;
    println!("PASS permanent handover after systemd shutdown and boot: HTTP and SOCKS5");
    Ok(())
}
