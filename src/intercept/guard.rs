use super::{Intercept, PORTS, Reason, Scope, Status, firewall, xray};
use crate::{
    runtime_text::message,
    storage::{Event, Paths, Settings, State},
};
use anyhow::{Context, Result};
use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

pub struct Guard {
    pid: Arc<AtomicU32>,
    changes: Receiver<Status>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}

fn memory_ok(min: Option<u64>) -> bool {
    let Some(min) = min else { return true };
    fs::read_to_string("/proc/meminfo").is_ok_and(|s| {
        s.lines()
            .find_map(|line| {
                line.strip_prefix("MemAvailable:")?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            })
            .is_some_and(|kib| kib / 1024 >= min)
    })
}

fn alive(pid: u32) -> bool {
    pid != 0
        && fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|s| {
            s.rsplit_once(") ")
                .is_some_and(|(_, s)| !s.starts_with(['Z', 'X', 'T', 't']))
        })
}

// A live child can still lose a listener. Inspect kernel socket tables
// without opening a probe connection that would count as client traffic.
fn listeners(config: &Intercept) -> bool {
    ["tcp", "tcp6", "udp", "udp6"].iter().all(|table| {
        let tcp = table.starts_with("tcp");
        let mut data = !tcp && !config.udp;
        let mut dns = config.scope != Scope::Selected;
        if data && dns {
            return true;
        }
        let Ok(file) = fs::File::open(format!("/proc/net/{table}")) else {
            return false;
        };
        for line in BufReader::new(file).lines().map_while(Result::ok) {
            let mut fields = line.split_ascii_whitespace();
            let Some((_, port)) = fields.nth(1).and_then(|s| s.split_once(':')) else {
                continue;
            };
            if fields.nth(1) != Some(if tcp { "0A" } else { "07" }) {
                continue;
            }
            let Ok(port) = u16::from_str_radix(port, 16) else {
                continue;
            };
            data |= port == PORTS[usize::from(!tcp)];
            dns |= port == PORTS[2];
            if data && dns {
                return true;
            }
        }
        false
    })
}

fn networks(settings: &Settings) -> Result<Vec<String>> {
    let mut entries = Vec::new();
    let mut geo = None;
    for rule in xray::rules(settings) {
        if crate::routing::valid_network(rule) {
            entries.push(rule.to_owned());
        } else if rule.starts_with("geoip:") {
            if geo.is_none() {
                let directory = settings
                    .geo_dir
                    .as_deref()
                    .context(message!(intercept_config))?;
                geo = Some(crate::geo::GeoFile::open(
                    &Path::new(directory).join("geoip.dat"),
                )?);
            }
            let file = geo.as_ref().context(message!(intercept_config))?;
            for item in file.members(rule)? {
                entries.push(item?);
            }
        }
    }
    entries.sort_unstable();
    entries.dedup();
    Ok(entries)
}

impl Guard {
    pub fn start(paths: &Paths, settings: &Settings, wake: SyncSender<()>) -> Result<Option<Self>> {
        let dir = paths.directory().to_owned();
        firewall::cleanup(&dir).map_err(|_| anyhow::anyhow!(message!(intercept_cleanup)))?;
        let Some(config) = settings.intercept.clone() else {
            return Ok(None);
        };
        firewall::require_free(&config).map_err(|_| anyhow::anyhow!(message!(intercept_busy)))?;
        let nets = if config.scope == Scope::Selected {
            networks(settings)?
        } else {
            vec![]
        };
        let pid = Arc::new(AtomicU32::new(0));
        let target = pid.clone();
        let (tx, changes) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("intercept".into())
            .spawn(move || {
                let mut status = Status::Disabled;
                let mut last_check = Instant::now();
                loop {
                    let id = target.load(Ordering::Acquire);
                    if id == u32::MAX {
                        break;
                    }
                    let next = check(&dir, &config, &nets, id, status, &mut last_check);
                    if next != status {
                        status = next;
                        if tx.send(next).is_err() {
                            break;
                        }
                        let _ = wake.try_send(());
                    }
                    thread::park_timeout(Duration::from_secs(1));
                }
                firewall::cleanup(&dir)
            })?;
        Ok(Some(Self {
            pid,
            changes,
            worker: Some(worker),
        }))
    }

    pub fn update(&self, pid: Option<u32>, state: &mut State, at: u64) -> bool {
        if self.pid.swap(pid.unwrap_or(0), Ordering::AcqRel) != pid.unwrap_or(0)
            && let Some(worker) = &self.worker
        {
            worker.thread().unpark();
        }
        let mut changed = false;
        for status in self.changes.try_iter() {
            state.intercept = status;
            state.history.push(Event {
                at,
                started_at: state.started_at,
                kind: match status {
                    Status::Active => "intercept.active",
                    Status::Suspended {
                        reason: Reason::Memory,
                    } => "intercept.memory",
                    Status::Suspended {
                        reason: Reason::Firewall,
                    } => "intercept.firewall",
                    _ => "intercept.xray",
                }
                .to_owned(),
                ..Event::default()
            });
            changed = true;
        }
        changed
    }

    fn stop(&mut self) -> Result<()> {
        if let Some(worker) = self.worker.take() {
            self.pid.store(u32::MAX, Ordering::Release);
            worker.thread().unpark();
            worker
                .join()
                .ok()
                .and_then(Result::ok)
                .context(message!(intercept_cleanup))?;
        }
        Ok(())
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.stop().is_err() {
            eprintln!("{}", message!(intercept_cleanup));
        }
    }
}

fn check(
    dir: &Path,
    cfg: &Intercept,
    nets: &[String],
    pid: u32,
    status: Status,
    last: &mut Instant,
) -> Status {
    let verify = status != Status::Active || last.elapsed() >= Duration::from_secs(10);
    let reason = if !alive(pid) || (verify && !listeners(cfg)) {
        Reason::Xray
    } else if !memory_ok(cfg.min_available_mib) {
        Reason::Memory
    } else if status == Status::Active {
        if !verify || firewall::healthy(dir) {
            if verify {
                *last = Instant::now();
            }
            return Status::Active;
        }
        Reason::Firewall
    } else if firewall::install(cfg, nets, PORTS, dir).is_ok() {
        *last = Instant::now();
        return Status::Active;
    } else {
        Reason::Firewall
    };
    if firewall::cleanup(dir).is_err() {
        return Status::Suspended {
            reason: Reason::Firewall,
        };
    }
    Status::Suspended { reason }
}
