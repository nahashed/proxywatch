//! Bound DNS work independently of the number of LAN source ports. Even
//! without TPROXY, Xray retains a UDP session per peer. Give each datagram
//! a short, isolated DNS-over-TCP exchange with the loopback dokodemo input.
use super::{
    Intercept, PORTS, QueryStats, RelayOptions, RelayStats, RelayTraffic, Scope, TransportStats,
    ipv6,
};
use crate::subscription::doh::wire;
use anyhow::Result;
use ipnet::IpNet;
use socket2::{Domain, Socket, Type};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    runtime::Builder,
    sync::{OwnedSemaphorePermit, Semaphore, oneshot},
    time::{Instant, timeout_at},
};

const PORT: u16 = PORTS[2];
const MAX_DATAGRAM: usize = 4096;
const HTTPS: u16 = 65;
// Admission is synchronous. Never spawn unbounded tasks waiting for a permit.
// The queue stores datagrams, not open connections to Xray.
struct Pool {
    active: Arc<Semaphore>,
    queue: Arc<Semaphore>,
    control: Arc<Semaphore>,
    deadline: Duration,
    stats: std::sync::Mutex<RelayStats>,
    question: Vec<u8>,
}

enum Admission {
    Control(OwnedSemaphorePermit),
    Active(OwnedSemaphorePermit, Lane),
    Waiting(OwnedSemaphorePermit, Lane),
}

#[derive(Clone, Copy)]
enum Transport {
    Udp4,
    Udp6,
    Tcp6,
}

#[derive(Clone, Copy)]
enum Question {
    A,
    Aaaa,
    Https,
    Other,
}

// How a client request arrived and, for a datagram, what it asked for.
#[derive(Clone, Copy)]
struct Lane {
    transport: Transport,
    question: Option<Question>,
}

impl Lane {
    fn datagram(peer: SocketAddr, packet: &[u8]) -> Self {
        Self {
            transport: if peer.is_ipv4() {
                Transport::Udp4
            } else {
                Transport::Udp6
            },
            question: Some(question(packet)),
        }
    }

    fn transport(self, traffic: &mut RelayTraffic) -> &mut TransportStats {
        match self.transport {
            Transport::Udp4 => &mut traffic.udp4,
            Transport::Udp6 => &mut traffic.udp6,
            Transport::Tcp6 => &mut traffic.tcp6,
        }
    }

    fn question(self, traffic: &mut RelayTraffic) -> Option<&mut QueryStats> {
        Some(match self.question? {
            Question::A => &mut traffic.a,
            Question::Aaaa => &mut traffic.aaaa,
            Question::Https => &mut traffic.https,
            Question::Other => &mut traffic.other,
        })
    }
}

// Read only the type of a single standard question. The name is skipped.
fn question(packet: &[u8]) -> Question {
    let kind = || {
        if packet.get(4..6)? != [0, 1] {
            return None;
        }
        let mut end = 12;
        loop {
            let length = usize::from(*packet.get(end)?);
            end += 1;
            if length == 0 {
                break;
            }
            if length > 63 {
                return None;
            }
            end += length;
        }
        Some(u16::from_be_bytes([
            *packet.get(end)?,
            *packet.get(end + 1)?,
        ]))
    };
    match kind() {
        Some(wire::A) => Question::A,
        Some(wire::AAAA) => Question::Aaaa,
        Some(HTTPS) => Question::Https,
        _ => Question::Other,
    }
}

impl Pool {
    fn new(options: RelayOptions) -> Arc<Self> {
        Arc::new(Self {
            active: Arc::new(Semaphore::new(options.concurrency)),
            queue: Arc::new(Semaphore::new(options.queue)),
            control: Arc::new(Semaphore::new(1)),
            deadline: Duration::from_millis(options.timeout_ms),
            stats: Default::default(),
            question: wire::question(super::xray::DNS_NAME, wire::A).expect("valid probe name"),
        })
    }

    fn record(&self, f: impl FnOnce(&mut RelayStats)) {
        f(&mut self.stats.lock().unwrap());
    }

    fn admit(&self, peer: SocketAddr, packet: &[u8], lane: Lane) -> Option<Admission> {
        // LAN clients cannot opt into the probe lane by asking for its name.
        if peer.ip().is_loopback() && packet.get(2..) == Some(&self.question[2..]) {
            let slot = self
                .control
                .clone()
                .try_acquire_owned()
                .ok()
                .map(Admission::Control);
            self.record(|s| {
                s.control.received += 1;
                if slot.is_none() {
                    s.control.overflows += 1;
                }
            });
            return slot;
        }
        self.record(|s| {
            lane.transport(&mut s.traffic).received += 1;
            if let Some(question) = lane.question(&mut s.traffic) {
                question.received += 1;
            }
        });
        if let Ok(permit) = self.active.clone().try_acquire_owned() {
            self.record(|s| {
                s.active += 1;
                s.peak_active = s.peak_active.max(s.active);
            });
            return Some(Admission::Active(permit, lane));
        }
        if let Ok(permit) = self.queue.clone().try_acquire_owned() {
            self.record(|s| {
                s.queued += 1;
                s.peak_queued = s.peak_queued.max(s.queued);
            });
            return Some(Admission::Waiting(permit, lane));
        }
        self.record(|s| {
            s.overflows += 1;
            lane.transport(&mut s.traffic).overflows += 1;
        });
        None
    }

    async fn run(
        &self,
        admission: Admission,
        deadline: Instant,
        task: impl Future<Output = io::Result<()>>,
    ) -> bool {
        let (_slot, lane) = match admission {
            Admission::Control(permit) => (permit, None),
            Admission::Active(permit, lane) => (permit, Some(lane)),
            Admission::Waiting(place, lane) => {
                let permit = timeout_at(deadline, self.active.clone().acquire_owned()).await;
                self.record(|s| {
                    s.queued -= 1;
                    if matches!(permit, Ok(Ok(_))) {
                        s.active += 1;
                        s.peak_active = s.peak_active.max(s.active);
                    } else {
                        s.timeouts += 1;
                        lane.transport(&mut s.traffic).queue_timeouts += 1;
                    }
                });
                drop(place);
                let Ok(Ok(permit)) = permit else { return false };
                (permit, Some(lane))
            }
        };
        let outcome = timeout_at(deadline, task).await;
        self.record(|s| {
            let Some(lane) = lane else {
                match outcome {
                    Ok(Ok(())) => s.control.completed += 1,
                    Ok(Err(_)) => s.control.errors += 1,
                    Err(_) => s.control.timeouts += 1,
                }
                return;
            };
            s.active -= 1;
            match outcome {
                Ok(Ok(())) => {
                    s.completed += 1;
                    lane.transport(&mut s.traffic).completed += 1;
                    if let Some(question) = lane.question(&mut s.traffic) {
                        question.completed += 1;
                    }
                }
                Ok(Err(_)) => {
                    s.errors += 1;
                    lane.transport(&mut s.traffic).errors += 1;
                }
                Err(_) => {
                    s.timeouts += 1;
                    lane.transport(&mut s.traffic).timeouts += 1;
                }
            }
        });
        matches!(outcome, Ok(Ok(())))
    }
}

// Reply only to standard, single-question requests. Strip additional
// records, preserve RD/CD and never copy client-supplied answer sections.
fn servfail(packet: &mut [u8]) -> Option<&[u8]> {
    if packet.len() < 12 || packet[2] & 0xf8 != 0 || packet[4..6] != [0, 1] {
        return None;
    }
    let mut end = 12;
    loop {
        let length = usize::from(*packet.get(end)?);
        end += 1;
        if length == 0 {
            break;
        }
        if length > 63 {
            return None;
        }
        end += length;
    }
    if end - 12 > 255 {
        return None;
    }
    let reply = packet.get_mut(..end + 4)?;
    reply[2] = 0x80 | (reply[2] & 1);
    reply[3] = 0x82 | (reply[3] & 0x10);
    reply[6..12].fill(0);
    Some(reply)
}

async fn reject(socket: &UdpSocket, peer: SocketAddr, packet: &mut [u8], pool: &Pool) {
    if let Some(reply) = servfail(packet) {
        // A full kernel send buffer must not block admission indefinitely.
        if matches!(
            tokio::time::timeout(Duration::from_millis(25), socket.send_to(reply, peer)).await,
            Ok(Ok(_))
        ) {
            pool.record(|s| s.servfail += 1);
        } else {
            pool.record(|s| s.errors += 1);
        }
    }
}

pub(super) struct Relay {
    pool: Arc<Pool>,
    stop: Option<oneshot::Sender<()>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn lan_socket(interface: &str, kind: Type) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV6, kind, None)?;
    socket.set_only_v6(true)?;
    socket.bind_device(Some(interface.as_bytes()))?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(kind == Type::STREAM)?;
    socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, PORT)).into())?;
    Ok(socket)
}

impl Relay {
    pub(super) fn snapshot(&self) -> RelayStats {
        *self.pool.stats.lock().unwrap()
    }

    pub(super) fn start(config: &Intercept) -> Result<Option<Self>> {
        if config.scope != Scope::Selected {
            return Ok(None);
        }
        let rt = Builder::new_current_thread().enable_all().build()?;
        let slots = Pool::new(config.relay);
        let sources: Arc<Vec<_>> = Arc::new(
            config
                .sources
                .iter()
                .map(|s| {
                    s.parse::<IpNet>()
                        .or_else(|_| s.parse::<std::net::IpAddr>().map(IpNet::from))
                })
                .collect::<Result<_, _>>()?,
        );
        let socket = rt.block_on(UdpSocket::bind((Ipv4Addr::LOCALHOST, PORT)))?;
        rt.spawn(udp(socket, slots.clone(), sources.clone()));
        if ipv6() && (sources.is_empty() || sources.iter().any(|net| net.addr().is_ipv6())) {
            let _enter = rt.enter();
            let socket = lan_socket(&config.interface, Type::DGRAM)?;
            let listener = lan_socket(&config.interface, Type::STREAM)?;
            listener.listen(32)?;
            rt.spawn(udp(
                UdpSocket::from_std(socket.into())?,
                slots.clone(),
                sources.clone(),
            ));
            rt.spawn(tcp6(
                TcpListener::from_std(listener.into())?,
                slots.clone(),
                sources,
            ));
        }
        let (stop, stopped) = oneshot::channel::<()>();
        let worker = thread::Builder::new()
            .name("gateway-dns".into())
            .spawn(move || {
                let _ = rt.block_on(stopped);
            })?;
        Ok(Some(Self {
            pool: slots,
            stop: Some(stop),
            worker: Some(worker),
        }))
    }
}

fn permitted(sources: &[IpNet], peer: SocketAddr) -> bool {
    peer.ip().is_loopback() || sources.is_empty() || sources.iter().any(|n| n.contains(&peer.ip()))
}

async fn udp(socket: UdpSocket, pool: Arc<Pool>, sources: Arc<Vec<IpNet>>) {
    let socket = Arc::new(socket);
    let mut bytes = [0u8; MAX_DATAGRAM + 1];
    loop {
        let Ok((len, peer)) = socket.recv_from(&mut bytes).await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if !(12..=MAX_DATAGRAM).contains(&len) || !permitted(&sources, peer) || bytes[2] & 0x80 != 0
        {
            continue;
        }
        let lane = Lane::datagram(peer, &bytes[..len]);
        let Some(admission) = pool.admit(peer, &bytes[..len], lane) else {
            reject(&socket, peer, &mut bytes[..len], &pool).await;
            continue;
        };
        let deadline = Instant::now() + pool.deadline;
        let mut packet = bytes[..len].to_vec();
        let socket = socket.clone();
        let pool = pool.clone();
        tokio::spawn(async move {
            if !pool
                .run(admission, deadline, exchange(&packet, peer, &socket))
                .await
            {
                reject(&socket, peer, &mut packet, &pool).await;
            }
        });
    }
}

async fn exchange(packet: &[u8], peer: SocketAddr, socket: &UdpSocket) -> io::Result<()> {
    let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, PORT)).await?;
    stream.set_nodelay(true)?;
    stream.write_u16(packet.len() as u16).await?;
    stream.write_all(packet).await?;
    let len = usize::from(stream.read_u16().await?);
    if len < 12 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut reply = vec![0; len.min(MAX_DATAGRAM)];
    stream.read_exact(&mut reply).await?;
    if reply[..2] != packet[..2] || reply[2] & 0x80 == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if len > MAX_DATAGRAM {
        // Signal truncation so the client retries over TCP.
        reply = packet.to_vec();
        reply[2] |= 0x82;
    }
    socket.send_to(&reply, peer).await?;
    Ok(())
}

async fn tcp6(listener: TcpListener, pool: Arc<Pool>, sources: Arc<Vec<IpNet>>) {
    loop {
        let Ok((mut client, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if !permitted(&sources, peer) {
            continue;
        }
        let lane = Lane {
            transport: Transport::Tcp6,
            question: None,
        };
        let Some(admission) = pool.admit(peer, &[], lane) else {
            continue;
        };
        let pool = pool.clone();
        let deadline = Instant::now() + pool.deadline;
        tokio::spawn(async move {
            pool.run(admission, deadline, async {
                let mut backend = TcpStream::connect((Ipv4Addr::LOCALHOST, PORT)).await?;
                tokio::io::copy_bidirectional(&mut client, &mut backend).await?;
                Ok(())
            })
            .await;
        });
    }
}

#[cfg(test)]
#[path = "../../tests/unit/intercept_relay.rs"]
mod tests;
