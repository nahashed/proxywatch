use super::{Node, Pool, Settings, State};
use crate::{
    api::{
        Command,
        paths::{Measurement, Outcome, Path, Request},
    },
    routing::{DirectBypass, PRIVATE_NETWORKS},
};
use ipnet::IpNet;
use reqwest::{Url, blocking::Client, redirect::Policy};
use serde_json::json;
use std::{
    collections::{BTreeMap, VecDeque},
    io::Read,
    net::IpAddr,
    sync::mpsc,
    time::{Duration, Instant},
};

struct Target {
    path: Path,
    node: Option<(usize, String)>,
}

pub(super) struct Scan {
    command: Command,
    request: Request,
    targets: VecDeque<Target>,
    results: Vec<Measurement>,
    running: Option<mpsc::Receiver<Measurement>>,
}

impl Scan {
    pub fn prepare(
        mut command: Command,
        settings: &Settings,
        state: &State,
        nodes: &[Node],
    ) -> Option<Self> {
        let request = serde_json::from_value::<Request>(command.body.take())
            .ok()
            .filter(Request::valid_limits);
        let Some(request) = request else {
            let _ = command
                .reply
                .send((400, json!({"error":"invalid_request"})));
            return None;
        };
        if !super::control::valid_url(&request.url) {
            let _ = command.reply.send((400, json!({"error":"invalid_url"})));
            return None;
        }
        // Use the same indices as /v1/nodes, including entries retained in state.
        let catalog: BTreeMap<_, _> = state
            .nodes
            .keys()
            .map(|name| (name, false))
            .chain(
                nodes
                    .iter()
                    .map(|node| (&node.name, settings.allows_node(&node.name))),
            )
            .collect();
        let mut targets: VecDeque<_> = catalog
            .into_iter()
            .enumerate()
            .filter_map(|(i, (name, allowed))| allowed.then_some((i, name)))
            .map(|(i, name)| Target {
                path: Path::Node,
                node: Some((i + 1, name.clone())),
            })
            .collect();
        if request.direct {
            targets.push_back(Target {
                path: Path::Direct,
                node: None,
            });
            if let Some(exit) = &settings.direct_bypass {
                let path = match exit {
                    DirectBypass::Fragment { .. } => Path::Fragment,
                    DirectBypass::Mark { .. } => Path::Mark,
                    DirectBypass::Socks { .. } => Path::Socks,
                };
                targets.push_back(Target { path, node: None });
            }
        }
        if targets.is_empty() {
            let _ = command.reply.send((409, json!({"error":"no_route"})));
            return None;
        }
        Some(Self {
            command,
            request,
            targets,
            results: Vec::new(),
            running: None,
        })
    }

    pub fn cancel(self) {
        let _ = self
            .command
            .reply
            .send((409, json!({"error":"route_unavailable"})));
    }

    // Run one transfer at a time, outside the monitor loop. A new attempt gets
    // a fresh client and rechecks eligibility against the current inventory.
    pub fn poll(
        mut self,
        settings: &Settings,
        state: &State,
        nodes: &[Node],
        pool: &Pool,
        wake: &mpsc::SyncSender<()>,
    ) -> Option<Self> {
        if self.command.reply.is_closed() {
            return None;
        }
        if let Some(receiver) = &self.running {
            match receiver.try_recv() {
                Ok(row) => self.results.push(row),
                Err(mpsc::TryRecvError::Empty) => return Some(self),
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.cancel();
                    return None;
                }
            }
            self.running = None;
        }
        while let Some(target) = self.targets.front() {
            let attempt = (self.results.len() % usize::from(self.request.repeat)) as u8 + 1;
            let mut row = Measurement {
                path: target.path,
                index: target.node.as_ref().map(|(index, _)| *index),
                attempt,
                ttfb_ms: None,
                total_ms: None,
                bytes: 0,
                kilobytes_per_second: None,
                result: Outcome::Unavailable,
            };
            let single = pool.single.as_ref();
            let client = match &target.node {
                Some((_, name)) if state.nodes.get(name).is_some_and(|h| h.retry_at.is_some()) => {
                    row.result = Outcome::Backoff;
                    None
                }
                Some((_, name)) => nodes
                    .iter()
                    .find(|n| &n.name == name && settings.allows_node(name))
                    .and_then(|n| single?.client(n)),
                None if matches!(target.path, Path::Direct) => {
                    direct_client(settings, &self.request.url)
                }
                None => single.and_then(|s| s.bypass_client()),
            };
            if attempt == self.request.repeat {
                self.targets.pop_front();
            }
            let Some(client) = client else {
                self.results.push(row);
                continue;
            };
            let (send, receive) = mpsc::sync_channel(1);
            let wake = wake.clone();
            let timeout = Duration::from_secs(settings.timeout_seconds);
            let url = self.request.url.clone();
            let limit = self.request.bytes;
            if std::thread::Builder::new()
                .name("proxywatch-path".into())
                .spawn(move || {
                    measure(&mut row, client, &url, limit, timeout);
                    let _ = send.send(row);
                    let _ = wake.try_send(());
                })
                .is_err()
            {
                self.cancel();
                return None;
            }
            self.running = Some(receive);
            return Some(self);
        }
        let _ = self
            .command
            .reply
            .send((200, json!({"results":self.results})));
        None
    }
}

fn measure(row: &mut Measurement, client: Client, url: &str, limit: u64, timeout: Duration) {
    let start = Instant::now();
    let elapsed = || start.elapsed().as_millis() as u64;
    row.result = Outcome::Failed;
    match client.get(url).timeout(timeout).send() {
        Ok(response) if response.status().is_success() => {
            let mut body = response.take(limit);
            let mut buffer = [0u8; 16384];
            loop {
                match body.read(&mut buffer) {
                    Ok(0) => {
                        if row.bytes > 0 {
                            row.result = Outcome::Ok;
                        }
                        break;
                    }
                    Ok(n) => {
                        row.ttfb_ms.get_or_insert_with(elapsed);
                        row.bytes += n as u64;
                    }
                    Err(_) => break,
                }
            }
        }
        Err(error) if error.is_timeout() => row.result = Outcome::Timeout,
        _ => {}
    }
    let duration = start.elapsed();
    if duration >= timeout {
        row.result = Outcome::Timeout;
    } else if matches!(row.result, Outcome::Ok) && !duration.is_zero() {
        row.kilobytes_per_second = Some(row.bytes as f64 / 1000.0 / duration.as_secs_f64());
    }
    row.total_ms = Some(duration.as_millis() as u64);
}

// Match Xray's direct exit restrictions, including for names resolved locally.
// Filtering the resolver's answers avoids a second, unchecked DNS lookup.
struct DirectDns(Vec<IpNet>);

impl DirectDns {
    fn allowed(&self, address: IpAddr) -> bool {
        let ip = address.to_canonical();
        self.0.iter().any(|net| net.contains(&ip))
            || !PRIVATE_NETWORKS
                .iter()
                .any(|net| net.parse::<IpNet>().unwrap().contains(&ip))
    }
}

impl reqwest::dns::Resolve for DirectDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allowed = Self(self.0.clone());
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((name.as_str().to_owned(), 0))
                .await?
                .filter(move |address| allowed.allowed(address.ip()));
            Ok(Box::new(addresses) as reqwest::dns::Addrs)
        })
    }
}

pub(super) fn direct_client(settings: &Settings, url: &str) -> Option<Client> {
    let dns = DirectDns(
        settings
            .routing
            .direct
            .iter()
            .filter_map(|entry| {
                entry
                    .parse::<IpNet>()
                    .ok()
                    .or_else(|| entry.parse::<IpAddr>().ok().map(IpNet::from))
            })
            .collect(),
    );
    let url = Url::parse(url).ok()?;
    // Numeric hosts bypass reqwest's resolver.
    if let Ok(ip) = url.host_str()?.trim_matches(['[', ']']).parse::<IpAddr>()
        && !dns.allowed(ip)
    {
        return None;
    }
    Client::builder()
        .no_proxy()
        .dns_resolver(std::sync::Arc::new(dns))
        .redirect(Policy::none())
        .user_agent(concat!("Proxywatch/", env!("CARGO_PKG_VERSION")))
        .build()
        .ok()
}

#[cfg(test)]
#[path = "../../tests/unit/paths.rs"]
mod tests;
