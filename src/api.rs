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

pub mod client;
mod http;
mod snapshot;
mod transport;

use bytes::Bytes;
use snapshot::Snapshot;
use std::{
    fs::OpenOptions,
    io::Read,
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::{Arc, RwLock},
};
use tokio::sync::broadcast;
use zeroize::Zeroizing;

pub fn read_token(settings: &Settings) -> Result<Zeroizing<String>> {
    let path = settings
        .api
        .token_file
        .as_deref()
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
            read_token(settings)?;
            Some(address)
        }
    };
    let metrics = settings
        .metrics_listen
        .as_deref()
        .map(loopback)
        .transpose()?;
    ensure!(api.is_none() || api != metrics, message!(api_address));
    for address in [api, metrics].into_iter().flatten() {
        ensure!(
            !settings.ports().contains(&Some(address.port())),
            message!(api_address)
        );
    }
    Ok(())
}

struct Shared {
    snapshot: RwLock<Snapshot>,
    endpoints: Bytes,
    commands: mpsc::SyncSender<Command>,
    wake: mpsc::SyncSender<()>,
    events: broadcast::Sender<Bytes>,
    auth: Option<http::Bearer>,
}

pub struct Server {
    shared: Arc<Shared>,
    commands: mpsc::Receiver<Command>,
    worker: Option<transport::Worker>,
    metrics: bool,
    configured: bool,
}

impl Server {
    pub fn start(paths: &Paths, settings: &Settings, wake: mpsc::SyncSender<()>) -> Result<Self> {
        validate(settings)?;
        let (commands, receiver) = mpsc::sync_channel(16);
        let auth = match settings.api.listen.as_deref() {
            None | Some("unix") => None,
            _ => Some(http::Bearer::new(&read_token(settings)?)?),
        };
        let configured = paths.has_settings();
        let endpoints = crate::webhooks::current_endpoints(settings);
        let shared = Arc::new(Shared {
            snapshot: RwLock::new(Snapshot::initial(configured)),
            endpoints: Bytes::from(
                serde_json::json!({"schema_version":1,"endpoints":endpoints}).to_string(),
            ),
            commands,
            wake,
            events: broadcast::channel(64).0,
            auth,
        });
        let worker = transport::Worker::start(paths, settings, shared.clone())?;
        Ok(Self {
            shared,
            commands: receiver,
            worker,
            metrics: settings.metrics_listen.is_some(),
            configured,
        })
    }

    pub fn update(&self, state: &State, nodes: &[Node]) {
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
