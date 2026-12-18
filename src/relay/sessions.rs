use super::Protocol;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap},
    io::{BufRead, BufReader, Read},
    sync::{Arc, Mutex, mpsc::SyncSender},
    time::Duration,
};
use tokio::{sync::watch, time::Instant};

#[derive(Debug, PartialEq)]
pub(crate) enum SelectionError {
    Save,
    ChoiceRequired(usize),
}

#[derive(Clone, Copy, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Choice {
    Keep,
    Close,
}

#[derive(Clone, Default)]
pub(crate) struct Sessions(Arc<Mutex<Registry>>);

#[derive(Default)]
struct Registry {
    pacing: PacingStats,
    next: u64,
    clients: HashMap<u64, Client>,
    wake: Option<SyncSender<()>>,
    targets: HashMap<String, (Option<usize>, String)>,
}

struct Client {
    node: Option<String>,
    service: Option<usize>,
    socket: Option<(Protocol, u16)>,
    deadline: watch::Sender<Option<Instant>>,
}

impl Registry {
    fn changed(&self) {
        if let Some(wake) = &self.wake {
            let _ = wake.try_send(());
        }
    }
}

pub(super) struct Lease {
    sessions: Sessions,
    id: u64,
}

impl Lease {
    pub fn connect(&self, protocol: Protocol, port: u16) {
        if let Some(client) = self.sessions.0.lock().unwrap().clients.get_mut(&self.id) {
            client.socket = Some((protocol, port));
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let mut registry = self.sessions.0.lock().unwrap();
        registry.clients.remove(&self.id);
        registry.changed();
    }
}

pub(super) async fn cancelled(mut expiry: watch::Receiver<Option<Instant>>) {
    loop {
        let at = *expiry.borrow_and_update();
        if let Some(at) = at {
            tokio::select! {
                _ = tokio::time::sleep_until(at) => break,
                _ = expiry.changed() => (),
            }
        } else if expiry.changed().await.is_err() {
            break;
        }
    }
}

#[derive(Default, Clone, Copy)]
pub(crate) struct PacingStats {
    pub admitted: u64,
    pub delayed: u64,
}

impl Sessions {
    pub(super) fn record_pacing(&self, delayed: bool) {
        let mut registry = self.0.lock().unwrap();
        registry.pacing.admitted = registry.pacing.admitted.saturating_add(1);
        if delayed {
            registry.pacing.delayed = registry.pacing.delayed.saturating_add(1);
        }
    }

    pub fn pacing_stats(&self) -> PacingStats {
        self.0.lock().unwrap().pacing
    }

    pub fn notify(&self, wake: SyncSender<()>) {
        self.0.lock().unwrap().wake = Some(wake);
    }

    #[cfg(test)]
    pub(crate) fn test_session(&self, name: &str) -> (impl Drop, watch::Receiver<Option<Instant>>) {
        self.register(name)
    }

    #[cfg(test)]
    pub(crate) fn test_service_session(
        &self,
        name: &str,
        service: usize,
    ) -> (impl Drop, watch::Receiver<Option<Instant>>) {
        let (lease, deadline) = self.register(name);
        self.0
            .lock()
            .unwrap()
            .clients
            .get_mut(&lease.id)
            .unwrap()
            .service = Some(service);
        (lease, deadline)
    }

    pub(super) fn register(&self, name: &str) -> (Lease, watch::Receiver<Option<Instant>>) {
        let mut registry = self.0.lock().unwrap();
        registry.next += 1;
        let id = registry.next;
        let (deadline, rx) = watch::channel(None);
        registry.clients.insert(
            id,
            Client {
                node: (!name.is_empty()).then(|| name.to_owned()),
                service: None,
                socket: None,
                deadline,
            },
        );
        registry.changed();
        (
            Lease {
                sessions: self.clone(),
                id,
            },
            rx,
        )
    }

    pub fn counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        for client in self.0.lock().unwrap().clients.values() {
            if let Some(node) = &client.node {
                *counts.entry(node.clone()).or_default() += 1;
            }
        }
        counts
    }

    // Keep the decision and the settings write under one admission lock. A failed
    // write or missing decision must never arm a timer or disconnect a client.
    pub fn select(
        &self,
        node: &str,
        service: Option<usize>,
        choice: Option<Choice>,
        timeout: Duration,
        persist: impl FnOnce() -> anyhow::Result<()>,
    ) -> Result<(), SelectionError> {
        let registry = self.0.lock().unwrap();
        let affected = registry.clients.values().filter(|c| {
            c.node.as_deref().is_some_and(|n| n != node)
                && (service.is_none() || c.service == service)
        });
        if choice.is_none() {
            let count = affected.clone().count();
            if count != 0 {
                return Err(SelectionError::ChoiceRequired(count));
            }
        }
        persist().map_err(|_| SelectionError::Save)?;
        let deadline = Instant::now()
            + if matches!(choice, Some(Choice::Keep)) {
                timeout
            } else {
                Duration::ZERO
            };
        for client in affected {
            client.deadline.send_if_modified(|old| {
                if old.is_some_and(|t| t <= deadline) {
                    return false;
                }
                *old = Some(deadline);
                true
            });
        }
        Ok(())
    }

    pub fn target(&self, tag: &str, service: Option<usize>, name: &str) {
        self.0
            .lock()
            .unwrap()
            .targets
            .insert(tag.to_owned(), (service, name.to_owned()));
    }

    pub fn remap_services(&self, old: &[crate::routing::Service], new: &[crate::routing::Service]) {
        let mut registry = self.0.lock().unwrap();
        for client in registry.clients.values_mut() {
            client.service = client
                .service
                .and_then(|i| old.get(i))
                .and_then(|previous| {
                    new.iter()
                        .position(|s| s.own_route && s.name == previous.name)
                });
        }
    }

    pub fn forget(&self, tag: &str) {
        self.0.lock().unwrap().targets.remove(tag);
    }

    // Only the dispatcher knows which routing rule won. Consume its private
    // pipe in bounded chunks. Never retain or forward URLs, users or log lines.
    pub fn observe(&self, pipe: impl Read) {
        let mut reader = BufReader::new(pipe);
        let mut buffer = Vec::new();
        loop {
            buffer.clear();
            let Ok(1..) = reader.by_ref().take(8192).read_until(b'\n', &mut buffer) else {
                break;
            };
            if !buffer.ends_with(b"\n") {
                if reader.skip_until(b'\n').is_err() {
                    break;
                }
                continue;
            }
            if let Ok(line) = std::str::from_utf8(&buffer) {
                self.attribute(line);
            }
        }
    }

    fn attribute(&self, line: &str) {
        let Some((_, source)) = line.split_once(" from ") else {
            return;
        };
        let Some((source, rest)) = source.split_once(" accepted ") else {
            return;
        };
        let Some(port) = source
            .strip_prefix("tcp:")
            .unwrap_or(source)
            .strip_prefix("127.0.0.1:")
            .and_then(|s| s.parse::<u16>().ok())
        else {
            return;
        };
        let Some((_, tags)) = rest.rsplit_once(" [") else {
            return;
        };
        let Some((protocol, tag)) = tags.split_once(']').and_then(|(t, _)| t.split_once(" -> "))
        else {
            return;
        };
        let protocol = match protocol.strip_prefix("sniff-").unwrap_or(protocol) {
            "http" => Protocol::Http,
            "socks" => Protocol::Socks,
            "mixed" => Protocol::Mixed,
            tag => {
                let Some(port) = tag
                    .strip_prefix(crate::routing::SERVICE_INBOUND)
                    .and_then(|s| s.parse().ok())
                else {
                    return;
                };
                Protocol::Service(port)
            }
        };
        let mut registry = self.0.lock().unwrap();
        let target = registry.targets.get(tag).cloned();
        if target.is_none()
            && !matches!(
                tag,
                "direct" | "direct-alt" | "direct-dpi" | "direct-dpi-alt" | "block"
            )
        {
            return;
        }
        if let Some(client) = registry
            .clients
            .values_mut()
            .find(|c| c.socket == Some((protocol, port)))
        {
            client.node = target.map(|(service, node)| {
                client.service = service;
                node
            });
            registry.changed();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decisions_are_scoped_and_do_not_extend_an_existing_deadline() {
        let live = Sessions::default();
        let (a, main) = live.register("A");
        let (b, service) = live.register("A");
        a.connect(Protocol::Http, 48001);
        b.connect(Protocol::Socks, 48002);
        live.target("svc-0-node-abc", Some(0), "B");
        live.observe(&b"date from 127.0.0.1:48001 accepted / [probe-node -> svc-0-node-abc]\ndate from tcp:127.0.0.1:48002 accepted tcp:host:1 [socks -> sniff-socks]\ndate from tcp:127.0.0.1:48002 accepted tcp:host:1 [sniff-socks -> svc-0-node-abc]\n"[..]);
        assert_eq!(live.counts()["B"], 1);
        let timeout = Duration::from_secs(30);
        assert_eq!(
            live.select("C", None, None, timeout, || panic!()),
            Err(SelectionError::ChoiceRequired(2))
        );
        assert_eq!(
            live.select(
                "C",
                Some(0),
                Some(Choice::Close),
                timeout,
                || anyhow::bail!("test")
            ),
            Err(SelectionError::Save)
        );
        assert!(main.borrow().is_none() && service.borrow().is_none());
        live.select("C", Some(0), Some(Choice::Keep), timeout, || Ok(()))
            .unwrap();
        let first = service.borrow().unwrap();
        assert!(main.borrow().is_none());
        live.select("A", None, Some(Choice::Keep), timeout * 2, || Ok(()))
            .unwrap();
        assert_eq!(service.borrow().unwrap(), first);
        live.select("A", None, Some(Choice::Close), timeout, || Ok(()))
            .unwrap();
        assert!(service.borrow().unwrap() <= Instant::now());
        assert!(main.borrow().is_none());
        drop((a, b));
        assert!(live.counts().is_empty());
    }
}
