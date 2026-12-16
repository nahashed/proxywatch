use super::support::*;
use super::wizard::Wizard;
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

#[path = "permanent.rs"]
mod permanent;
#[path = "saved.rs"]
mod saved;

pub use permanent::{permanent, verify_boot};

const PROXY: &str = "proxywatch.service";
const XRAY_UNIT: &str = "xray.service";
const USER: &str = "user@0.service";
const CONDITION: &str = "/run/legacy-xray-available";
const TRANSFER: &str = "Test the subscription for handover";
const CHECK: &str = "Test the subscription on a temporary port";
const CHECKED: &str = "The subscription passed the check on a temporary port.";
const CONFIRM: &str = "Temporarily stop xray.service";
const DURATION: &str = "How long should Proxywatch own these ports?";

fn settings_file() -> std::path::PathBuf {
    Path::new(SETTINGS).join("settings.json")
}

fn save_settings(name: &str, interval: Option<u32>) -> Result<String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(SETTINGS)?;
    let mut settings = json!({
        "language": "en", "instance_name": name,
        "subscription_url": format!("http://127.0.0.1:{DIRECT}/sub"), "check_url": TARGET,
        "diagnostic_urls": [], "xray_binary": XRAY,
    });
    if let Some(seconds) = interval {
        settings["interval_seconds"] = json!(seconds);
    }
    let text = settings.to_string();
    fs::write(settings_file(), &text)?;
    Ok(text)
}

fn settings_ports() -> Result<(u16, u16)> {
    let settings: Value = serde_json::from_slice(&fs::read(settings_file())?)?;
    let port = |key: &str| -> Result<u16> {
        Ok(settings[key]
            .as_u64()
            .with_context(|| format!("missing {key}"))?
            .try_into()?)
    };
    Ok((port("http_port")?, port("socks_port")?))
}

fn legacy_files() -> Result<(Vec<u8>, Vec<u8>)> {
    Ok((fs::read(CONFIG)?, fs::read(UNIT)?))
}

fn traffic(body: &str) -> Result<()> {
    verify_traffic(body, HTTP_PORT, SOCKS_PORT)
}

fn socks_client() -> Result<TcpStream> {
    let mut stream = connect(SOCKS_PORT)?;
    connect_socks(&mut stream)?;
    Ok(stream)
}

fn assert_original(original: &str) -> Result<()> {
    ensure!(
        property_of(XRAY_UNIT, "InvocationID")? == original,
        "legacy Xray restarted"
    );
    Ok(())
}

fn wait_start_limit() -> Result<()> {
    wait_for("configured service to exhaust its start limit", 30, || {
        Ok(property_of(PROXY, "ActiveState")? == "failed"
            && property_of(PROXY, "NRestarts")?.parse::<u32>()? >= 3)
    })
}

fn wait_restart() -> Result<()> {
    wait_for("automatic restart after a failed bind", 15, || {
        Ok(property_of(PROXY, "SubState")? == "auto-restart")
    })
}

fn assert_clean_handover() -> Result<()> {
    ensure!(requests(DIRECT, "/sub") > 0, "missing subscription request");
    ensure!(
        requests(UPSTREAM, "/health") > 0,
        "missing health check through the upstream"
    );
    Ok(())
}

fn verify_system_setup(name: &str) -> Result<()> {
    if name == "system-saved" {
        save_settings("Existing root setup", None)?;
        let mut wizard = Wizard::new(false)?;
        wizard.choose_main("Configure Proxywatch")?;
        wizard.choose("Exit without saving", "\r")?;
        wizard.wait("Enable and start the Proxywatch system service")?;
        let listener = listen(SOCKS_PORT)?;
        wizard.send("\r")?;
        wizard.wait("The service or ports changed")?;
        ensure!(!active(PROXY, false)? && enabled(PROXY, false)? == "disabled");
        ensure!(listener.local_addr()?.port() == SOCKS_PORT);
        // Connecting proves the wizard left the competing socket listening.
        listener.set_nonblocking(true)?;
        let _peer = connect(SOCKS_PORT)?;
        listener.accept()?;
    }
    {
        let mut wizard = Wizard::new(false)?;
        if name == "system-first-save" {
            wizard.first_save()?;
        } else {
            wizard.choose_main("Configure Proxywatch")?;
            wizard.choose("Exit without saving", "\r")?;
            wizard.choose("Enable and start the Proxywatch system service", "\r")?;
        }
        wizard.wait("The Proxywatch system service is enabled and running")?;
    }
    ensure!(enabled(PROXY, false)? == "enabled" && active(PROXY, false)?);
    ensure!(!active(USER, false)?);
    let (http, socks) = settings_ports()?;
    verify_traffic("upstream", http, socks)
}

pub fn scenario(name: &str) -> Result<()> {
    reset()?;
    clear_requests();
    let mut upstream = Upstream::start()?;
    let system = name.starts_with("system-") || name.starts_with("saved-");
    let _user = (system || matches!(name, "foreground" | "manager-change"))
        .then(UserManager::stop)
        .transpose()?;
    let _unit = system.then(PackagedSystemUnit::install).transpose()?;
    if matches!(name, "system-first-save" | "system-saved") {
        return verify_system_setup(name);
    }

    let foreign = matches!(name, "foreign" | "saved-foreign")
        .then(|| listen(HTTP_PORT))
        .transpose()?;
    let condition = (name == "restore-failed").then_some(CONDITION);
    if let Some(path) = condition {
        fs::write(path, "")?;
    }
    start_legacy(Legacy {
        extra: name == "extra",
        foreign: foreign.is_some(),
        restart_condition: condition,
        ..Default::default()
    })?;
    let original = property_of(XRAY_UNIT, "InvocationID")?;
    if name == "saved-changed" {
        fs::OpenOptions::new()
            .append(true)
            .open(CONFIG)?
            .write_all(b"\n")?;
    }
    let before = legacy_files()?;
    if name.starts_with("saved-") {
        saved::saved_conflict(name, &original, foreign.as_ref())?;
    } else {
        first_handover(name, &original, &mut upstream, foreign.as_ref())?;
    }
    ensure!(enabled(XRAY_UNIT, false)? == "enabled");
    ensure!(legacy_files()? == before, "legacy files changed");
    Ok(())
}

fn first_handover(
    name: &str,
    original: &str,
    upstream: &mut Upstream,
    foreign: Option<&TcpListener>,
) -> Result<()> {
    let mut connection = (name == "busy").then(socks_client).transpose()?;
    let mut wizard = Wizard::new(false)?;
    wizard.first_save()?;
    wizard.wait("Local ports are in use")?;
    wizard.wait("Return to settings")?;
    if matches!(name, "busy" | "extra" | "foreign") {
        if name == "busy" {
            wizard.choose(CHECK, "jjj\r")?;
            wizard.wait(CHECKED)?;
            wizard.wait("Return to settings")?;
            ensure!(requests(UPSTREAM, "/health") > 0);
            ensure!(!settings_file().exists());
        }
        wizard.send("jj\r")?;
        wizard.wait("Exit without saving")?;
        ensure!(!wizard.log().contains(TRANSFER));
        assert_original(original)?;
        ensure!(active(XRAY_UNIT, false)? && !settings_file().exists());
        match name {
            "busy" => {
                ensure!(
                    wizard
                        .log()
                        .contains("Incoming TCP clients are still connected.")
                );
                check_live_connection(connection.as_mut().context("missing client")?)?;
            }
            "extra" => ensure!(wizard.log().contains(
                "The Xray configuration declares additional or duplicate proxy listeners."
            )),
            "foreign" => {
                ensure!(
                    wizard
                        .log()
                        .contains("Another process listens on a selected TCP port.")
                );
                let listener = foreign.context("missing listener")?;
                listener.set_nonblocking(true)?;
                let _peer = connect(HTTP_PORT)?;
                listener.accept()?;
            }
            _ => unreachable!(),
        }
        return Ok(());
    }

    if name == "probe-failure" {
        upstream.stop()?;
        wizard.choose(TRANSFER, "jjj\r")?;
        wizard.wait("No subscription node passed")?;
        assert_original(original)?;
        ensure!(!settings_file().exists());
        return traffic("direct");
    }

    wizard.choose(TRANSFER, "jjj\r")?;
    if name == "system-handover" {
        wizard.choose(DURATION, "\r")?;
    }
    wizard.wait(CONFIRM)?;
    assert_original(original)?;
    assert_clean_handover()?;
    match name {
        "manager-change" => {
            ensure!(
                wizard
                    .log()
                    .contains("Proxywatch will run in this terminal")
            );
            run(&["systemctl", "start", USER])?;
        }
        "system-handover" => ensure!(
            wizard
                .log()
                .contains("Proxywatch will run as the system service")
        ),
        "late-client" => connection = Some(socks_client()?),
        "rollback" | "restore-failed" => {
            upstream.stop()?;
            if name == "restore-failed" {
                fs::remove_file(CONDITION)?;
            }
        }
        _ => {}
    }
    wizard.send("k\r")?;
    match name {
        "manager-change" | "late-client" => {
            wizard.wait("The port owner, connections or settings changed.")?;
            assert_original(original)?;
            ensure!(!settings_file().exists());
            if let Some(client) = connection.as_mut() {
                check_live_connection(client)?;
            } else {
                traffic("direct")?;
            }
        }
        "restore-failed" => {
            wait_for("replacement started", 15, || active(PROXY, true))?;
            wizard.send("\x03")?;
            wizard.wait("Could not confirm that the original service was restored.")?;
            ensure!(!active(XRAY_UNIT, false)? && !active(PROXY, true)?);
            ensure!(!settings_file().exists());
        }
        "rollback" => {
            wait_for("rollback restarts the original instance", 85, || {
                let current = property_of(XRAY_UNIT, "InvocationID")?;
                Ok(!current.is_empty() && current != original && active(XRAY_UNIT, false)?)
            })?;
            wizard.wait_for("The original Xray service is active.", 15)?;
            traffic("direct")?;
            ensure!(!active(PROXY, true)? && !settings_file().exists());
        }
        _ => {
            let foreground = name == "foreground";
            let user = name != "system-handover";
            if foreground {
                wizard.wait("Press Ctrl+C to return them to Xray.")?;
            } else {
                let scope = if user { "user" } else { "system" };
                wizard.wait(&format!("The Proxywatch {scope} service is running"))?;
            }
            traffic("upstream")?;
            ensure!(property_of(XRAY_UNIT, "ActiveState")? == "inactive");
            if foreground {
                wizard.send("\x03")?;
                wizard.wait("The original Xray service is active again.")?;
                traffic("direct")?;
            } else {
                ensure!(active(PROXY, user)? && enabled(PROXY, user)? == "disabled");
            }
            ensure!(settings_ports()? == (HTTP_PORT, SOCKS_PORT));
        }
    }
    if name == "foreground" {
        drop(wizard);
        let saved = fs::read(settings_file())?;
        let restored = property_of(XRAY_UNIT, "InvocationID")?;
        let mut wizard = Wizard::new(false)?;
        wizard.saved_handover()?;
        wizard.choose(CONFIRM, "\r")?;
        wizard.wait("Close menu")?;
        ensure!(fs::read(settings_file())? == saved);
        assert_original(&restored)?;
    }
    Ok(())
}
