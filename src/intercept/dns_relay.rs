//! Bound DNS work independently of the number of LAN source ports. Even
//! without TPROXY, Xray retains a UDP session per peer. Give each datagram
//! a short, isolated DNS-over-TCP exchange with the loopback dokodemo input.
use super::{Intercept, PORTS, Scope, ipv6};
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
    sync::{Semaphore, oneshot},
    time::timeout,
};

const PORT: u16 = PORTS[2];
const MAX_DATAGRAM: usize = 4096;
const TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Relay {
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
    pub(super) fn start(config: &Intercept) -> Result<Option<Self>> {
        if config.scope != Scope::Selected {
            return Ok(None);
        }
        let rt = Builder::new_current_thread().enable_all().build()?;
        let slots = Arc::new(Semaphore::new(32));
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
                slots,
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
            stop: Some(stop),
            worker: Some(worker),
        }))
    }
}

fn permitted(sources: &[IpNet], peer: SocketAddr) -> bool {
    peer.ip().is_loopback() || sources.is_empty() || sources.iter().any(|n| n.contains(&peer.ip()))
}

async fn udp(socket: UdpSocket, slots: Arc<Semaphore>, sources: Arc<Vec<IpNet>>) {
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
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let packet = bytes[..len].to_vec();
        let socket = socket.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _ = timeout(TIMEOUT, exchange(&packet, peer, &socket)).await;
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
        return Ok(());
    }
    let mut reply = vec![0; len.min(MAX_DATAGRAM)];
    stream.read_exact(&mut reply).await?;
    if reply[..2] != packet[..2] || reply[2] & 0x80 == 0 {
        return Ok(());
    }
    if len > MAX_DATAGRAM {
        // Signal truncation so the client retries over TCP.
        reply = packet.to_vec();
        reply[2] |= 0x82;
    }
    socket.send_to(&reply, peer).await?;
    Ok(())
}

async fn tcp6(listener: TcpListener, slots: Arc<Semaphore>, sources: Arc<Vec<IpNet>>) {
    loop {
        let Ok((mut client, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        if !permitted(&sources, peer) {
            continue;
        }
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        tokio::spawn(async move {
            let _permit = permit;
            let _ = timeout(TIMEOUT, async {
                let mut backend = TcpStream::connect((Ipv4Addr::LOCALHOST, PORT)).await?;
                tokio::io::copy_bidirectional(&mut client, &mut backend).await
            })
            .await;
        });
    }
}
