use crate::{
    runtime_text::message,
    storage::{Paths, Settings, State},
    subscription::Node,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::mpsc;
use tokio::sync::oneshot;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: Option<String>,
    pub token_file: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: Some("unix".into()),
            token_file: None,
        }
    }
}

pub struct Command {
    pub path: String,
    pub body: Value,
    pub reply: oneshot::Sender<(u16, Value)>,
}

pub mod clash;
pub mod client;
mod http;
pub mod paths;
mod snapshot;
mod transport;

use bytes::Bytes;
use snapshot::Snapshot;
use std::{
    fs::{File, OpenOptions},
    io::Read,
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Arc, Mutex, RwLock},
};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

const RECORD: &str = "api.runtime";

impl Config {
    // The running endpoint can differ from the settings that reload must
    // validate. Record only the address and token file path, never the token.
    fn publish(&self, paths: &Paths) -> Result<(File, tempfile::TempPath)> {
        let runtime = paths.runtime_directory(true)?;
        let file = tempfile::NamedTempFile::new_in(&runtime)?;
        fs2::FileExt::try_lock_exclusive(file.as_file())?;
        serde_json::to_writer(file.as_file(), self)?;
        let path = runtime.join(RECORD);
        let file = file.persist(&path)?;
        Ok((file, tempfile::TempPath::try_from_path(path)?))
    }

    fn running(paths: &Paths) -> Result<Self> {
        let unavailable = crate::cli_text::text().api_connect;
        ensure!(crate::stop::running(paths)?, unavailable);
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(paths.runtime_directory(false)?.join(RECORD))?;
        let meta = file.metadata()?;
        // SAFETY: geteuid takes no arguments and has no preconditions.
        let uid = unsafe { nix::libc::geteuid() };
        ensure!(
            meta.is_file() && meta.uid() == uid && meta.mode() & 0o077 == 0,
            unavailable
        );
        // A stale record can survive SIGKILL, including during the interval
        // between a new monitor taking daemon.lock and binding its own API.
        ensure!(
            fs2::FileExt::try_lock_shared(&file)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
            unavailable
        );
        Ok(serde_json::from_reader(file.take(65536))?)
    }
}

fn read_token(api: &Config) -> Result<Zeroizing<String>> {
    read_secret(api.token_file.as_deref())
}

fn read_secret(path: Option<&str>) -> Result<Zeroizing<String>> {
    let path = path
        .map(Path::new)
        .filter(|path| path.is_absolute())
        .context(message!(api_token))?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)
        .context(message!(api_token))?;
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.permissions().mode() & 0o7777 == 0o600,
        message!(api_token)
    );
    let mut token = Zeroizing::new(String::new());
    file.take(4099)
        .read_to_string(&mut token)
        .context(message!(api_token))?;
    if token.ends_with('\n') {
        token.pop();
        if token.ends_with('\r') {
            token.pop();
        }
    }
    let content = token.trim_end_matches('=');
    ensure!(
        !content.is_empty()
            && token.len() <= 4096
            && content
                .bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || b"-._~+/".contains(&ch)),
        message!(api_token)
    );
    Ok(token)
}

fn loopback(raw: &str) -> Result<SocketAddrV4> {
    let address = raw
        .parse::<SocketAddrV4>()
        .ok()
        .filter(|addr| addr.ip() == &Ipv4Addr::LOCALHOST && addr.port() != 0);
    address.context(message!(api_address))
}

pub fn validate(settings: &Settings) -> Result<()> {
    let api = match settings.api.listen.as_deref() {
        None | Some("unix") => None,
        Some(raw) => {
            let address = loopback(raw)?;
            read_token(&settings.api)?;
            Some(address)
        }
    };
    let metrics = settings
        .metrics_listen
        .as_deref()
        .map(loopback)
        .transpose()?;
    ensure!(api.is_none() || api != metrics, message!(api_address));
    if let Some(config) = &settings.clash_api {
        let port = config.address()?.port();
        ensure!(
            !settings.proxy_ports().any(|bound| bound == port)
                && [api, metrics]
                    .into_iter()
                    .flatten()
                    .all(|a| a.port() != port),
            message!(clash_address)
        );
        config.secret()?;
    }
    for address in [api, metrics].into_iter().flatten() {
        ensure!(
            !settings.proxy_ports().any(|port| port == address.port()),
            message!(api_address)
        );
    }
    Ok(())
}

type Gateway = (crate::intercept::Status, Option<crate::intercept::Checks>);

struct Shared {
    snapshot: RwLock<Snapshot>,
    gateway: Mutex<Option<Gateway>>,
    endpoints: Bytes,
    commands: mpsc::SyncSender<Command>,
    wake: mpsc::SyncSender<()>,
    events: broadcast::Sender<Bytes>,
    auth: Option<http::Bearer>,
    dashboard: Option<clash::Dashboard>,
}

impl Shared {
    fn status(&self) -> Bytes {
        let (bytes, saved) = {
            let snapshot = self.snapshot.read().unwrap();
            (snapshot.status.clone(), snapshot.gateway)
        };
        let live = *self.gateway.lock().unwrap();
        let Some((status, checks)) = live.filter(|reading| *reading != saved) else {
            return bytes;
        };
        // A blocking network operation can delay the monitor checkpoint. Only
        // re-encode on the API thread while the guard is ahead of the snapshot.
        let mut body: Value = serde_json::from_slice(&bytes).expect("serialized status");
        body["intercept"] = crate::automation::intercept_summary(status, checks);
        body.to_string().into()
    }
}

pub struct Server {
    shared: Arc<Shared>,
    commands: mpsc::Receiver<Command>,
    worker: Option<transport::Worker>,
    _endpoint: (File, tempfile::TempPath),
    metrics: bool,
    configured: bool,
}

impl Server {
    pub fn start(paths: &Paths, settings: &Settings, wake: mpsc::SyncSender<()>) -> Result<Self> {
        validate(settings)?;
        let (commands, receiver) = mpsc::sync_channel(16);
        let auth = match settings.api.listen.as_deref() {
            None | Some("unix") => None,
            _ => Some(http::Bearer::new(&read_token(&settings.api)?)?),
        };
        let configured = paths.has_settings();
        let endpoints = crate::webhooks::current_endpoints(settings);
        let shared = Arc::new(Shared {
            snapshot: RwLock::new(Snapshot::initial(configured)),
            gateway: Mutex::new(None),
            endpoints: Bytes::from(
                serde_json::json!({"schema_version":1,"endpoints":endpoints}).to_string(),
            ),
            commands,
            wake,
            events: broadcast::channel(64).0,
            auth,
            dashboard: settings
                .clash_api
                .as_ref()
                .map(|config| clash::Dashboard::new(config, settings))
                .transpose()?,
        });
        let worker = transport::Worker::start(paths, settings, shared.clone())?;
        Ok(Self {
            shared,
            commands: receiver,
            worker,
            _endpoint: settings.api.publish(paths).context(message!(api_start))?,
            metrics: settings.metrics_listen.is_some(),
            configured,
        })
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn intercept_reporter(
        &self,
    ) -> impl Fn(crate::intercept::Status, Option<crate::intercept::Checks>) + Send + 'static {
        let shared = self.shared.clone();
        move |status, checks| {
            // Do not wait on monitor serialization, SQLite or network I/O here.
            *shared.gateway.lock().unwrap() = Some((status, checks));
        }
    }

    pub fn update(&self, settings: &Settings, state: &State, nodes: &[Node]) {
        if let Some(dashboard) = &self.shared.dashboard {
            dashboard.update(settings, state, nodes);
        }
        if self.worker.is_some() {
            self.shared.snapshot.write().unwrap().update(
                state,
                nodes,
                self.configured,
                self.metrics,
            );
        }
    }

    pub fn emit(&self, event: &Value) {
        if self.shared.events.receiver_count() > 0 {
            let payload = format!("data: {event}\n\n");
            if payload.len() <= 65536 {
                let _ = self.shared.events.send(Bytes::from(payload));
            }
        }
    }

    pub fn try_command(&self) -> Option<Command> {
        self.commands.try_recv().ok()
    }
}

#[cfg(test)]
#[path = "../tests/unit/api.rs"]
mod tests;
