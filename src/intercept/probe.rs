//! Probe the shared Xray locally. A slow WAN, a blocked web site or a failed
//! provider must not be mistaken for a broken interception engine.
use super::{Checks, Measurement, Outcome, PORTS, Reason, Scope, xray};
use crate::{storage::ProxyAuth, subscription::doh::wire};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::rand::{SystemRandom, generate};
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::{Instant, timeout_at},
};

#[cfg(test)]
const BUDGET: Duration = Duration::from_millis(1500);

fn question() -> Option<Vec<u8>> {
    let mut request = wire::question(xray::DNS_NAME, wire::A)?;
    let token = generate::<[u8; 2]>(&SystemRandom::new()).ok()?.expose();
    request[..2].copy_from_slice(&token);
    Some(request)
}

async fn dns_tcp(addr: SocketAddr) -> Option<()> {
    let mut stream = TcpStream::connect(addr).await.ok()?;
    let request = question()?;
    stream.write_u16(request.len() as u16).await.ok()?;
    stream.write_all(&request).await.ok()?;
    let len = usize::from(stream.read_u16().await.ok()?);
    let mut bytes = [0; 512];
    stream.read_exact(bytes.get_mut(..len)?).await.ok()?;
    answer(&mut bytes[..len], &request)
}

async fn dns(addr: SocketAddr) -> Option<()> {
    // The UDP frontend forwards to Xray over TCP. Probe the whole path.
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.ok()?;
    socket.connect(addr).await.ok()?;
    let request = question()?;
    socket.send(&request).await.ok()?;
    let mut bytes = [0; 513];
    let count = socket.recv(&mut bytes).await.ok()?;
    answer(&mut bytes[..count], &request)
}

fn answer(bytes: &mut [u8], request: &[u8]) -> Option<()> {
    if !(12..=512).contains(&bytes.len()) || bytes[..2] != request[..2] {
        return None;
    }
    // The DoH decoder expects a zero ID after matching the DNS response.
    bytes[..2].fill(0);
    let (address, _) = wire::answer(bytes, xray::DNS_NAME, wire::A)??;
    (address == xray::DNS_ANSWER.parse::<Ipv4Addr>().ok()?).then_some(())
}

async fn respond(listener: &TcpListener, path: &str) -> io::Result<()> {
    let (mut socket, peer) = listener.accept().await?;
    let mut bytes = [0; 2048];
    let mut used = 0;
    while !bytes[..used].ends_with(b"\r\n\r\n") {
        let n = socket.read(&mut bytes[used..]).await?;
        if n == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        used += n;
    }
    if peer.ip() != Ipv4Addr::LOCALHOST
        || !bytes[..used].starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes())
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    socket
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        .await
}

async fn request(proxy: &Endpoint, origin: SocketAddr, path: &str) -> io::Result<()> {
    let mut socket = TcpStream::connect(proxy.0).await?;
    let auth = STANDARD.encode(format!("{}:{}", proxy.1.username, proxy.1.password));
    let req = format!(
        "GET http://{origin}{path} HTTP/1.1\r\nHost: {origin}\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n"
    );
    socket.write_all(req.as_bytes()).await?;
    let mut status = [0; 13];
    socket.read_exact(&mut status).await?;
    if &status != b"HTTP/1.1 204 " {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

pub(super) type Endpoint = (SocketAddr, ProxyAuth);

async fn http(proxy: &Endpoint, port: u16) -> Option<()> {
    let listener = TcpListener::bind((xray::ORIGIN, port)).await.ok()?;
    let origin = listener.local_addr().ok()?;
    let nonce = generate::<[u8; 16]>(&SystemRandom::new()).ok()?.expose();
    let path = format!("/{:032x}", u128::from_be_bytes(nonce));
    // Require both directions of the exchange, not just a status code.
    tokio::try_join!(respond(&listener, &path), request(proxy, origin, &path)).ok()?;
    Some(())
}

async fn measure(deadline: Instant, stage: impl Future<Output = Option<()>>) -> Measurement {
    let start = Instant::now();
    let result = match timeout_at(deadline, stage).await {
        Ok(Some(())) => Outcome::Ok,
        Ok(None) => Outcome::Failed,
        Err(_) => Outcome::Timeout,
    };
    Measurement {
        result,
        elapsed_ms: start.elapsed().as_millis() as u64,
    }
}

impl Checks {
    pub(super) fn failure(self) -> Option<Reason> {
        if self.dns.is_some_and(|m| m.result != Outcome::Ok) {
            Some(Reason::Dns)
        } else if self.http.is_none_or(|m| m.result != Outcome::Ok) {
            Some(Reason::Request)
        } else {
            None
        }
    }
}

pub(super) async fn check(
    cfg: &super::Intercept,
    proxy: &Endpoint,
    previous: Option<Checks>,
) -> Checks {
    let dns_addr = (cfg.scope == Scope::Selected).then(|| (Ipv4Addr::LOCALHOST, PORTS[2]).into());
    check_with(
        dns_addr,
        proxy,
        PORTS[0],
        Duration::from_millis(cfg.probe.budget_ms),
        previous,
    )
    .await
}

async fn check_with(
    dns_addr: Option<SocketAddr>,
    proxy: &Endpoint,
    port: u16,
    budget: Duration,
    previous: Option<Checks>,
) -> Checks {
    // Both stages share one deadline. An unattempted stage is null, never a success.
    let deadline = Instant::now() + budget;
    // Run the diagnostic independently. A healthy backend must not mask a
    // broken client-facing UDP path, nor consume the HTTP stage's budget.
    let backend = async { Some(measure(deadline, dns_tcp(dns_addr?)).await) };
    let frontend = async {
        let dns = match dns_addr {
            Some(addr) => Some(measure(deadline, dns(addr)).await),
            None => None,
        };
        let http = if dns.is_none_or(|m| m.result == Outcome::Ok) {
            Some(measure(deadline, http(proxy, port)).await)
        } else {
            None
        };
        (dns, http)
    };
    let (dns_tcp, (dns, http)) = tokio::join!(backend, frontend);
    let mut checks = Checks {
        checked_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
        budget_ms: budget.as_millis() as u64,
        dns,
        dns_tcp,
        relay: None,
        http,
        consecutive_failures: 0,
    };
    if checks.failure().is_some() {
        checks.consecutive_failures =
            previous.map_or(1, |p| p.consecutive_failures.saturating_add(1));
    }
    checks
}

#[cfg(test)]
#[path = "../../tests/unit/intercept_probe.rs"]
mod tests;
