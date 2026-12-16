use super::*;
use std::io::Read;
use std::os::unix::fs::MetadataExt;

fn port_report(screen: &str, port: u16, owner: Option<(&str, &str)>, count: u32) -> Result<()> {
    // dialoguer inserts CSI sequences among the visible lines, including inside the menu.
    let mut chars = screen.chars().peekable();
    let mut text = String::new();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.next_if_eq(&'[').is_some() {
            chars.by_ref().find(|c| ('@'..='~').contains(c));
        } else if c != '\r' {
            text.push(c);
        }
    }
    let is_header =
        |s: &str| s.starts_with("HTTP 127.0.0.1:") || s.starts_with("SOCKS5 127.0.0.1:");
    let mut lines = text.lines();
    let prefix = format!("127.0.0.1:{port}");
    lines
        .find(|line| is_header(line) && line.split_whitespace().nth(1) == Some(prefix.as_str()))
        .with_context(|| format!("no report for port {port}: {text}"))?;
    let section: Vec<_> = lines.take_while(|line| !is_header(line)).collect();
    if let Some((pid, name)) = owner {
        let expected = format!("Owner: {name} (PID {pid})");
        ensure!(
            section.iter().any(|line| line.trim() == expected),
            "missing {expected} in {section:?}"
        );
    } else {
        ensure!(
            section
                .iter()
                .any(|line| line.contains("Owner unavailable")),
            "{section:?}"
        );
    }
    let clients = format!("Connected clients: {count}");
    ensure!(
        section.iter().any(|line| line.trim() == clients),
        "missing {clients} in {section:?}"
    );
    Ok(())
}

pub(super) fn saved_conflict(
    name: &str,
    original: &str,
    foreign: Option<&TcpListener>,
) -> Result<()> {
    let saved = save_settings("Existing root setup", None)?;
    let file = settings_file();
    let original_stat = fs::metadata(&file)?;
    let unchanged = || -> Result<()> {
        let current = fs::metadata(&file)?;
        ensure!(
            current.ino() == original_stat.ino()
                && current.modified()? == original_stat.modified()?
        );
        ensure!(fs::read_to_string(&file)? == saved);
        Ok(())
    };
    if name == "saved-new-ports" {
        run(&["systemctl", "--no-block", "enable", "--now", PROXY])?;
        wait_start_limit()?;
        let (http, socks) = (11809, 11808);
        let mut wizard = Wizard::new(false)?;
        wizard.open_saved_conflict()?;
        wizard.choose("Back to main menu", "\r")?;
        wizard.choose("HTTP only", "\r")?;
        wizard.choose("SOCKS5 port", &format!("{socks}\r"))?;
        wizard.choose("HTTP port", &format!("{http}\r"))?;
        wizard.wait("Exit without saving")?;
        unchanged()?;
        wizard.send("\r")?;
        wizard.wait("The Proxywatch system service is enabled and running.")?;
        drop(wizard);
        ensure!(active(PROXY, false)? && enabled(PROXY, false)? == "enabled");
        ensure!(active(XRAY_UNIT, false)?);
        assert_original(original)?;
        ensure!(settings_ports()? == (http, socks));
        verify_traffic("upstream", http, socks)?;
        return traffic("direct");
    }
    let pid = property_of(XRAY_UNIT, "MainPID")?;
    let restricted = name == "saved-restricted";
    let xray_owner = (!restricted).then_some((pid.as_str(), "xray"));
    if restricted {
        let path = format!("/proc/{pid}/exe");
        ensure!(!status(&["setpriv", "--bounding-set=-sys_ptrace", "readlink", &path])?.success());
    }
    let mut clients = Vec::new();
    if name == "saved-busy" {
        run(&["systemctl", "--no-block", "start", PROXY])?;
        wait_restart()?;
        clients.push(socks_client()?);
        clients.push(socks_client()?);
        let mut http = connect(HTTP_PORT)?;
        connect_http_tunnel(&mut http)?;
        clients.push(http);
    }

    let mut wizard = Wizard::new(restricted)?;
    wizard.open_saved_conflict()?;
    wizard.wait("Back to main menu")?;
    let log = wizard.log();
    let section = log
        .rsplit_once("Local ports are in use")
        .context("missing conflict screen")?
        .1;
    if name == "saved-busy" {
        port_report(section, SOCKS_PORT, xray_owner, 2)?;
        port_report(section, HTTP_PORT, xray_owner, 1)?;
        ensure!(section.contains("Incoming TCP clients are still connected."));
        wizard.choose(CHECK, "jjj\r")?;
        wizard.wait(CHECKED)?;
        wizard.wait("Back to main menu")?;
        assert_clean_handover()?;
        unchanged()?;
        ensure!(active(XRAY_UNIT, false)?);
        assert_original(original)?;
        for mut client in clients {
            check_live_connection(&mut client)?;
        }
        assert_original(original)?;
        wizard.send("j\r")?;
        wizard.wait("Local ports are in use")?;
        wizard.wait(TRANSFER)?;
        let log = wizard.log();
        let (initial, clean) = log
            .rsplit_once("Local ports are in use")
            .context("missing updated conflict screen")?;
        ensure!(!initial.contains(TRANSFER));
        port_report(clean, SOCKS_PORT, xray_owner, 0)?;
        port_report(clean, HTTP_PORT, xray_owner, 0)?;
        wizard.send("jjj\r")?;
        wizard.choose(DURATION, "\r")?;
        wizard.wait(CONFIRM)?;
        assert_original(original)?;
        unchanged()?;
        ensure!(requests(UPSTREAM, "/health") > 0);
        wizard.send("k\r")?;
        wizard.wait_for("The Proxywatch system service is running", 75)?;
        ensure!(active(PROXY, false)? && !active(XRAY_UNIT, false)?);
        return traffic("upstream");
    }

    let reason = match name {
        "saved-foreign" => "Another process listens on a selected TCP port.",
        "saved-changed" => {
            "An Xray configuration file or directory changed after the service started."
        }
        "saved-restricted" => {
            "Cannot confirm that the main process of xray.service runs the xray executable."
        }
        _ => anyhow::bail!("unknown saved conflict: {name}"),
    };
    ensure!(section.contains(reason), "expected {reason} in {section}");
    port_report(section, SOCKS_PORT, xray_owner, 0)?;
    let self_pid = std::process::id().to_string();
    let executable = std::env::current_exe()?;
    let self_name = executable
        .file_name()
        .and_then(|name| name.to_str())
        .context("missing test executable name")?;
    let owner = if foreign.is_some() {
        Some((self_pid.as_str(), self_name))
    } else {
        xray_owner
    };
    port_report(section, HTTP_PORT, owner, 0)?;
    wizard.send("jj\r")?;
    wizard.wait("Close menu")?;
    ensure!(!wizard.log().contains(TRANSFER));
    ensure!(requests(DIRECT, "/sub") == 0);
    unchanged()?;
    assert_original(original)?;
    ensure!(active(XRAY_UNIT, false)? && !active(PROXY, false)?);
    if let Some(listener) = foreign {
        listener.set_nonblocking(true)?;
        let mut client = connect(HTTP_PORT)?;
        listener.accept()?.0.write_all(b"foreign")?;
        let mut body = [0; 7];
        client.read_exact(&mut body)?;
        ensure!(&body == b"foreign");
    }
    Ok(())
}
