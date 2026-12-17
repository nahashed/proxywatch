use crate::{
    engine::HandoverProbe,
    runtime_text::message,
    storage::{Paths, Settings},
    subscription,
    user_service::{Scope, UserService},
    xray_listeners::{self, XrayListeners},
};
use anyhow::{Result, anyhow, ensure};
use nix::{
    sys::signal::{Signal, killpg},
    unistd::Pid,
};
use reqwest::{blocking::Client, redirect::Policy};
use std::{
    env, fs,
    io::{self, Write},
    net::{Ipv4Addr, TcpListener},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        OnceLock,
        atomic::{AtomicU8, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum StartMode {
    Service(Scope),
    Foreground,
}

impl StartMode {
    pub fn detect(paths: &Paths, explicit_directory: bool) -> Self {
        UserService::installed(paths.directory(), explicit_directory)
            .map_or(Self::Foreground, |service| Self::Service(service.scope()))
    }
}

pub fn available(paths: &Paths, explicit_directory: bool) -> bool {
    cfg!(target_os = "linux")
        && !explicit_directory
        && fs::metadata("/proc/self").is_ok_and(|p| p.uid() == 0)
        && env::current_exe().is_ok_and(|p| p == Path::new("/usr/local/bin/proxywatch"))
        && Paths::resolve(None).is_ok_and(|default| default.directory() == paths.directory())
        && paths.lock().is_ok()
}

pub struct BindIssue {
    pub port: u16,
    pub kind: io::ErrorKind,
}

fn bind_issues(settings: &Settings) -> Vec<BindIssue> {
    settings
        .proxy_ports()
        .filter_map(|port| {
            TcpListener::bind((settings.listen_address, port))
                .err()
                .map(|error| BindIssue {
                    port,
                    kind: error.kind(),
                })
        })
        .collect()
}

pub fn conflicts(settings: &Settings) -> Vec<u16> {
    bind_issues(settings)
        .into_iter()
        .map(|issue| issue.port)
        .collect()
}

pub fn external_bind_issues(
    paths: &Paths,
    settings: &Settings,
    explicit_directory: bool,
) -> Vec<BindIssue> {
    let mut issues = bind_issues(settings);
    if !issues
        .iter()
        .any(|issue| issue.kind == io::ErrorKind::AddrInUse)
        || !paths.has_settings()
    {
        return issues;
    }
    if !fs::File::open(paths.directory().join("daemon.lock")).is_ok_and(|file| {
        fs2::FileExt::try_lock_shared(&file).is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
    }) {
        if let Some(service) = UserService::installed(paths.directory(), explicit_directory) {
            let activated = service.activated_ports(settings);
            issues.retain(|issue| {
                issue.kind != io::ErrorKind::AddrInUse || !activated.contains(&issue.port)
            });
        }
        return issues;
    }
    if let Some((address, bound, services)) = crate::stop::bound_listeners(paths) {
        if address != settings.listen_address && !address.is_unspecified() {
            return issues;
        }
        issues.retain(|issue| {
            issue.kind != io::ErrorKind::AddrInUse
                || (!bound.contains(&Some(issue.port)) && !services.contains(&issue.port))
        });
        return issues;
    }
    if settings.listen_address != Ipv4Addr::LOCALHOST {
        return issues;
    }
    // Older monitors have no control endpoint. Linux can still verify their open sockets.
    let pid = lock_owner_pid(paths).or_else(|| {
        UserService::installed(paths.directory(), explicit_directory)
            .filter(|service| service.active())
            .and_then(|service| service.pid())
    });
    if let Some(pid) = pid {
        issues.retain(|issue| {
            issue.kind != io::ErrorKind::AddrInUse
                || !xray_listeners::owns_loopback_port(pid, issue.port)
        });
    }
    issues
}

#[cfg(target_os = "linux")]
pub(crate) fn flock_pid(paths: &Paths) -> Option<u32> {
    // Linux exposes the PID holding this installation's flock, including a foreground monitor.
    let metadata = fs::metadata(paths.directory().join("daemon.lock")).ok()?;
    let locks = fs::read_to_string("/proc/locks").ok()?;
    locks.lines().find_map(|row| {
        let mut fields = row.split_ascii_whitespace().skip(1);
        if fields.next()? != "FLOCK" || fields.next()? != "ADVISORY" || fields.next()? != "WRITE" {
            return None;
        }
        let pid = fields.next()?.parse::<u32>().ok()?;
        let mut file = fields.next()?.split(':');
        (u32::from_str_radix(file.next()?, 16).ok()? == nix::libc::major(metadata.dev())
            && u32::from_str_radix(file.next()?, 16).ok()? == nix::libc::minor(metadata.dev())
            && file.next()?.parse::<u64>().ok()? == metadata.ino())
        .then_some(pid)
    })
}

#[cfg(target_os = "linux")]
pub(crate) fn lock_owner_pid(paths: &Paths) -> Option<u32> {
    let pid = flock_pid(paths)?;
    let owner = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let program = env::current_exe().ok()?;
    let executable = owner.as_os_str().as_encoded_bytes();
    let path = executable.strip_suffix(b" (deleted)").unwrap_or(executable);
    (path == program.as_os_str().as_encoded_bytes()).then_some(pid)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn lock_owner_pid(_: &Paths) -> Option<u32> {
    None
}

// The TUI and the monitor are separate processes. Defer terminal signals during the
// transfer so an interrupt cannot leave the original service stopped halfway through.
static SIGNAL_STATE: AtomicU8 = AtomicU8::new(0);
struct InterruptGuard;
impl InterruptGuard {
    fn begin() -> Result<Self> {
        static INSTALLED: OnceLock<bool> = OnceLock::new();
        let installed = INSTALLED.get_or_init(|| {
            ctrlc::set_handler(|| {
                if SIGNAL_STATE.swap(2, Ordering::SeqCst) == 0 {
                    std::process::exit(130);
                }
            })
            .is_ok()
        });
        ensure!(*installed, message!(install_signal_handler));
        SIGNAL_STATE.store(1, Ordering::SeqCst);
        Ok(Self)
    }

    fn interrupted(&self) -> bool {
        SIGNAL_STATE.load(Ordering::SeqCst) == 2
    }
}

impl Drop for InterruptGuard {
    fn drop(&mut self) {
        SIGNAL_STATE.store(0, Ordering::SeqCst);
    }
}

pub fn verify_route(settings: &Settings) -> Result<()> {
    let interrupt = InterruptGuard::begin()?;
    let mut subscription = subscription::load(settings).map_err(|error| {
        if error.is::<subscription::PanelNotices>() {
            error
        } else {
            anyhow!(message!(handover_probe))
        }
    })?;
    settings.filter_nodes(&mut subscription.nodes)?;
    subscription::doh::Resolver::new(settings)?.replace(&mut subscription.nodes);
    for node in subscription
        .nodes
        .iter()
        .filter(|node| settings.allows_node(&node.name))
    {
        ensure!(!interrupt.interrupted(), message!(handover_probe));
        let Ok(engine) = HandoverProbe::start(settings, node) else {
            continue;
        };
        let route = engine.route;
        let http = route.http.map(|a| a.port());
        let socks = route.socks.map(|a| a.port());
        // The engine's readiness connections may still be closing while /proc is enumerated.
        let deadline = Instant::now() + Duration::from_secs(1);
        loop {
            if interrupt.interrupted() {
                return Err(anyhow!(message!(handover_probe)));
            }
            let separate_owned = (http.is_none() && socks.is_none())
                || xray_listeners::owns_listeners(engine.pid(), http, socks);
            if separate_owned
                && route.mixed.is_none_or(|addr| {
                    xray_listeners::owns_listeners(engine.pid(), Some(addr.port()), None)
                })
            {
                if engine
                    .probe(
                        &settings.check_url,
                        Duration::from_secs(settings.timeout_seconds),
                    )
                    .is_ok()
                    && !interrupt.interrupted()
                {
                    return Ok(());
                }
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }
    Err(anyhow!(message!(handover_probe)))
}

fn systemctl(args: &[&str]) -> Option<Output> {
    let result = Command::new("/usr/bin/systemctl")
        .args(["--system", "--no-ask-password", "--no-pager"])
        .args(args)
        .env_remove("DBUS_SYSTEM_BUS_ADDRESS")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .output()
        .ok()?;
    result.status.success().then_some(result)
}

fn system_xray(action: &str) -> bool {
    systemctl(&[action, "xray.service"]).is_some()
}

// Only change the standard multi-user target link. Generic `systemctl disable` can
// remove unrelated administrator-created links and propagate to units named in Also=.
#[derive(PartialEq, Eq)]
struct BootLink {
    path: PathBuf,
    fragment: PathBuf,
    previous: Option<PathBuf>,
}

impl BootLink {
    fn read(unit: &str) -> Option<Self> {
        let result = systemctl(&[
            "show",
            "--all",
            "--property=Id,Names,LoadState,NeedDaemonReload,FragmentPath,UnitFileState,WantedBy,RequiredBy,UpheldBy",
            unit,
        ])?;
        let properties = std::str::from_utf8(&result.stdout).ok()?;
        let property = |key| properties.lines().find_map(|line| line.strip_prefix(key));
        if property("Id=")? != unit
            || property("Names=")? != unit
            || property("LoadState=")? != "loaded"
            || property("NeedDaemonReload=")? != "no"
            || !property("RequiredBy=")?.is_empty()
            || !property("UpheldBy=")?.is_empty()
        {
            return None;
        }
        let wants = Path::new("/etc/systemd/system/multi-user.target.wants");
        if !fs::symlink_metadata(wants).ok()?.is_dir() {
            return None;
        }
        let path = wants.join(unit);
        let fragment = PathBuf::from(property("FragmentPath=")?);
        if !fragment.is_absolute() || !fragment.is_file() {
            return None;
        }
        let previous = match fs::read_link(&path) {
            Ok(target)
                if path.canonicalize().ok()? == fragment.canonicalize().ok()?
                    && property("UnitFileState=")? == "enabled"
                    && property("WantedBy=")? == "multi-user.target" =>
            {
                Some(target)
            }
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && property("UnitFileState=")? == "disabled"
                    && property("WantedBy=")?.is_empty() =>
            {
                None
            }
            _ => return None,
        };
        Some(Self {
            path,
            fragment,
            previous,
        })
    }

    fn matches(&self, expected: Option<&Path>) -> bool {
        match fs::read_link(&self.path) {
            Ok(target) => Some(target.as_path()) == expected,
            Err(e) => e.kind() == io::ErrorKind::NotFound && expected.is_none(),
        }
    }

    fn change(&self, from: Option<&Path>, to: Option<&Path>) -> bool {
        if !self.matches(from) {
            return false;
        }
        if from == to {
            return true;
        }
        match to {
            Some(target) => std::os::unix::fs::symlink(target, &self.path).is_ok(),
            None => fs::remove_file(&self.path).is_ok(),
        }
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct BootPlan {
    proxywatch: BootLink,
    xray: BootLink,
}

impl BootPlan {
    pub(crate) fn inspect(mode: StartMode) -> Option<Self> {
        if mode != StartMode::Service(Scope::System) {
            return None;
        }
        Some(Self {
            proxywatch: BootLink::read("proxywatch.service")?,
            xray: BootLink::read("xray.service")?,
        })
    }

    pub(crate) fn xray_has_boot_dependencies() -> bool {
        let Some(output) = systemctl(&[
            "show",
            "--all",
            "--property=WantedBy,RequiredBy,UpheldBy",
            "xray.service",
        ]) else {
            return false;
        };
        String::from_utf8_lossy(&output.stdout).lines().any(|line| {
            line.split_once('=').is_some_and(|(property, units)| {
                units
                    .split_ascii_whitespace()
                    .any(|unit| property != "WantedBy" || unit != "multi-user.target")
            })
        })
    }

    fn commit(&self, service: &UserService<'_>, interrupt: &InterruptGuard) -> Result<()> {
        let inspect = || Self::inspect(StartMode::Service(Scope::System));
        ensure!(
            inspect().as_ref() == Some(self) && service.active() && !interrupt.interrupted(),
            message!(handover_changed)
        );
        let proxy = &self.proxywatch;
        let xray = &self.xray;
        let proxy_old = proxy.previous.as_deref();
        let xray_old = xray.previous.as_deref();
        let proxy_new = Some(proxy_old.unwrap_or(&proxy.fragment));
        // Remember exactly which links this transaction changed, including their original spelling.
        ensure!(
            proxy.change(proxy_old, proxy_new),
            message!(handover_boot_failed)
        );
        let xray_changed = xray.change(xray_old, None);
        if xray_changed
            && systemctl(&["daemon-reload"]).is_some()
            && inspect().is_some_and(|plan| {
                plan.proxywatch.fragment == proxy.fragment
                    && plan.xray.fragment == xray.fragment
                    && plan.proxywatch.previous.as_deref() == proxy_new
                    && plan.xray.previous.is_none()
            })
            && service.active()
            && !interrupt.interrupted()
        {
            return Ok(());
        }
        let xray_restored = !xray_changed || xray.change(None, xray_old);
        let proxy_restored = proxy.change(proxy_new, proxy_old);
        ensure!(
            xray_restored
                && proxy_restored
                && systemctl(&["daemon-reload"]).is_some()
                && inspect().as_ref() == Some(self),
            message!(handover_boot_restore)
        );
        Err(anyhow!(message!(handover_boot_failed)))
    }
}

enum Target {
    Service(UserService<'static>),
    Terminal(Option<Child>),
}

impl Target {
    fn prepare(paths: &Paths, mode: StartMode) -> Result<Self> {
        match (mode, UserService::installed(paths.directory(), false)) {
            (StartMode::Foreground, None) => Ok(Self::Terminal(None)),
            (StartMode::Service(expected), Some(service))
                if service.scope() == expected && service.available_for_handover() =>
            {
                Ok(Self::Service(service))
            }
            _ => Err(anyhow!(message!(handover_changed))),
        }
    }

    fn start(&mut self) -> bool {
        match self {
            Self::Service(service) => service.start(),
            Self::Terminal(slot) => {
                *slot = Command::new("/usr/local/bin/proxywatch")
                    .arg("run")
                    .stdin(Stdio::null())
                    .process_group(0)
                    .spawn()
                    .ok();
                slot.is_some()
            }
        }
    }

    fn pid(&mut self) -> Option<u32> {
        match self {
            Self::Service(service) => service.pid(),
            Self::Terminal(slot) => {
                let child = slot.as_mut()?;
                child.try_wait().ok()?.is_none().then(|| child.id())
            }
        }
    }

    fn stop(&mut self) -> bool {
        match self {
            Self::Service(service) => service.stop(),
            Self::Terminal(None) => true,
            Self::Terminal(Some(child)) => {
                if child.try_wait().is_ok_and(|status| status.is_some()) {
                    return true;
                }
                // The child and its Xray instances share their own process group.
                let group = Pid::from_raw(child.id() as i32);
                let _ = killpg(group, Signal::SIGTERM);
                let deadline = Instant::now() + Duration::from_secs(8);
                while Instant::now() < deadline {
                    if child.try_wait().is_ok_and(|status| status.is_some()) {
                        return true;
                    }
                    thread::sleep(Duration::from_millis(100));
                }
                killpg(group, Signal::SIGKILL).is_ok() && child.wait().is_ok()
            }
        }
    }
}

fn wait_for_route(
    target: &mut Target,
    settings: &Settings,
    interrupt: &InterruptGuard,
) -> Result<()> {
    let mut clients = Vec::new();
    for (scheme, port) in [
        ("http", settings.http_port),
        ("socks5h", settings.socks_port),
    ] {
        if let Some(port) = port {
            clients.push(
                Client::builder()
                    .no_proxy()
                    .proxy(crate::engine::authenticated_proxy(
                        &format!("{scheme}://127.0.0.1:{port}"),
                        settings.proxy_auth.as_ref(),
                    )?)
                    .redirect(Policy::none())
                    .timeout(Duration::from_secs(settings.timeout_seconds.min(3)))
                    .build()?,
            );
        }
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while !interrupt.interrupted() && Instant::now() < deadline {
        let Some(pid) = target.pid() else {
            break;
        };
        if xray_listeners::owns_listeners(pid, settings.http_port, settings.socks_port)
            && clients.iter().all(|client| {
                client
                    .get(&settings.check_url)
                    .send()
                    .is_ok_and(|r| r.status().is_success() || r.status().is_redirection())
            })
            && !interrupt.interrupted()
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(250));
    }
    Err(anyhow!(message!(handover_start)))
}

fn restore(settings: &Settings) -> bool {
    if !system_xray("start") {
        return false;
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    while Instant::now() < deadline {
        if xray_listeners::inspect(settings.http_port, settings.socks_port).is_some() {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
    false
}

// The service inspector verifies separate HTTP and SOCKS inbounds only.
// A mixed listener is never a valid replacement for an inspected port.
fn matches_listeners(settings: &Settings, http: Option<u16>, socks: Option<u16>) -> bool {
    settings.ports() == [http, socks, None]
}

const HANDOVER_MARKER: &str = "handover.pending";

pub(crate) fn take_handover(paths: &Paths, settings: &Settings) -> Option<bool> {
    let marker = paths.directory().join(HANDOVER_MARKER);
    let metadata = fs::symlink_metadata(&marker).ok()?;
    if !metadata.is_file() || metadata.len() > 256 {
        return None;
    }
    let contents = paths.read::<(std::net::IpAddr, [Option<u16>; 3], bool)>(HANDOVER_MARKER);
    fs::remove_file(marker).ok()?;
    let (address, ports, permanent) = contents.ok()??;
    (address == settings.listen_address
        && ports == settings.ports()
        && metadata.modified().ok()?.elapsed().ok()? <= Duration::from_secs(90))
    .then_some(permanent)
}

pub fn cutover(
    paths: &Paths,
    settings: &Settings,
    inspected: &XrayListeners,
    mode: StartMode,
    previous: Option<&Settings>,
    boot: Option<&BootPlan>,
) -> Result<()> {
    ensure!(
        settings.listen_address == Ipv4Addr::LOCALHOST
            && available(paths, false)
            && !inspected.busy,
        message!(handover_changed)
    );
    let interrupt = InterruptGuard::begin()?;
    let mut target = Target::prepare(paths, mode)?;
    paths.with_handover_settings(previous, settings, || {
        ensure!(
            !interrupt.interrupted()
                && matches_listeners(settings, inspected.http, inspected.socks)
                && xray_listeners::inspect(inspected.http, inspected.socks).as_ref()
                    == Some(inspected),
            message!(handover_changed)
        );
        if let Some(boot) = boot {
            ensure!(
                BootPlan::inspect(mode).as_ref() == Some(boot),
                message!(handover_changed)
            );
        }
        if let Target::Service(service) = &target {
            ensure!(service.prepare_handover(), message!(handover_changed));
            ensure!(
                xray_listeners::inspect(inspected.http, inspected.socks).as_ref()
                    == Some(inspected),
                message!(handover_changed)
            );
        }
        // Protect the rollback as well as startup from concurrent configuration writes.
        let mut new_attempted = false;
        let attempt: Result<()> = (|| {
            ensure!(system_xray("stop"), message!(handover_stop));
            ensure!(
                !interrupt.interrupted() && conflicts(settings).is_empty(),
                message!(handover_changed)
            );
            paths.write(
                HANDOVER_MARKER,
                &(settings.listen_address, settings.ports(), boot.is_some()),
            )?;
            new_attempted = true;
            ensure!(target.start(), message!(handover_start));
            wait_for_route(&mut target, settings, &interrupt)?;
            Ok(())
        })();
        if new_attempted {
            let _ = fs::remove_file(paths.directory().join(HANDOVER_MARKER));
        }
        let boot_result = if attempt.is_ok() {
            match (boot, &target) {
                (Some(plan), Target::Service(service)) => plan.commit(service, &interrupt),
                (None, _) => Ok(()),
                _ => Err(anyhow!(message!(handover_changed))),
            }
        } else {
            Ok(())
        };
        if attempt.is_err() || boot_result.is_err() {
            let stopped = !new_attempted || target.stop();
            let restored = restore(settings);
            ensure!(stopped, message!(handover_target_stop));
            ensure!(restored, message!(handover_restore_failed));
            boot_result?;
            return Err(anyhow!(message!(handover_restored)));
        }
        Ok(())
    })?;
    if matches!(mode, StartMode::Foreground) {
        let _ = writeln!(io::stderr().lock(), "{}", message!(handover_foreground));
        while !interrupt.interrupted() && target.pid().is_some() {
            thread::sleep(Duration::from_millis(150));
        }
        let stopped = target.stop();
        let restored = restore(settings);
        ensure!(stopped, message!(handover_target_stop));
        ensure!(restored, message!(handover_restore_failed));
        let _ = writeln!(io::stderr().lock(), "{}", message!(handover_returned));
    }
    Ok(())
}

#[cfg(test)]
mod address_tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn handover_marker_is_consumed_once_for_matching_ports_only() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let paths = Paths::resolve(Some(tmp.path().to_owned()))?;
        let mut settings = Settings::default();
        for permanent in [false, true] {
            paths.write(
                HANDOVER_MARKER,
                &(settings.listen_address, settings.ports(), permanent),
            )?;
            assert_eq!(take_handover(&paths, &settings), Some(permanent));
            assert_eq!(take_handover(&paths, &settings), None);
        }
        paths.write(
            HANDOVER_MARKER,
            &(settings.listen_address, settings.ports(), true),
        )?;
        std::mem::swap(&mut settings.http_port, &mut settings.socks_port);
        assert_eq!(take_handover(&paths, &settings), None);
        assert!(!paths.directory().join(HANDOVER_MARKER).exists());
        Ok(())
    }

    #[test]
    fn bind_conflicts_are_scoped_to_the_requested_address() -> Result<()> {
        let ipv4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = ipv4.local_addr()?.port();
        let mut settings = Settings {
            http_port: Some(port),
            socks_port: None,
            ..Settings::default()
        };
        assert_eq!(conflicts(&settings), [port]);
        settings.listen_address = Ipv6Addr::LOCALHOST.into();
        if let Ok(ipv6) = TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
            assert_eq!(conflicts(&settings), [port]);
            drop(ipv6);
            // A concurrent fork can retain the socket until exec closes its descriptors.
            let deadline = Instant::now() + Duration::from_secs(1);
            while !conflicts(&settings).is_empty() {
                ensure!(Instant::now() < deadline, "IPv6 listener remained busy");
                std::thread::sleep(Duration::from_millis(5));
            }
            settings.listen_address = Ipv4Addr::LOCALHOST.into();
            assert_eq!(conflicts(&settings), [port]);
        }
        Ok(())
    }

    #[test]
    fn mixed_listener_blocks_cutover_even_when_other_ports_match() -> Result<()> {
        let mixed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = mixed.local_addr()?.port();
        let settings = Settings {
            http_port: Some(if port == 10809 { 10810 } else { 10809 }),
            socks_port: None,
            mixed_port: Some(port),
            ..Settings::default()
        };
        assert!(conflicts(&settings).contains(&port));
        assert!(!matches_listeners(&settings, settings.http_port, None));
        assert!(!matches_listeners(
            &settings,
            settings.http_port,
            Some(port)
        ));
        drop(mixed);
        assert!(!matches_listeners(&settings, settings.http_port, None));
        Ok(())
    }
}
