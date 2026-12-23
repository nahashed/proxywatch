//! Probe the shared Xray locally. A slow WAN, a blocked web site or a failed
//! provider must not be mistaken for a broken interception engine.
use super::{
    Checks, Measurement, Outcome, PORTS, Reason, Scope, UdpDiagnostics, UdpFailure, UdpStage,
    Unconfirmed, xray,
};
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

// Only retry a fast local failure. The cutoff is not an extra timeout.
const FAST_FAILURE: Duration = Duration::from_millis(50);

async fn dns(
    addr: SocketAddr,
    deadline: Instant,
    retries: u64,
    mut send: impl AsyncFnMut(&UdpSocket, &[u8]) -> io::Result<usize>,
) -> (Measurement, UdpDiagnostics) {
    let start = Instant::now();
    let mut diag = UdpDiagnostics {
        retries,
        ..Default::default()
    };
    let mut previous_id = None;
    let result = loop {
        let attempt = Instant::now();
        let mut failure = UdpFailure {
            stage: UdpStage::Bind,
            elapsed_ms: 0,
            errno: None,
            response_bytes: None,
            rcode: None,
            id_match: None,
        };
        // The UDP frontend forwards to Xray over TCP. Each attempt gets
        // a fresh socket and ID, even if the OS reuses the source port.
        let exchange = async {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            failure.stage = UdpStage::Connect;
            socket.connect(addr).await?;
            failure.stage = UdpStage::Question;
            let mut request = question().ok_or(io::ErrorKind::InvalidData)?;
            if previous_id == Some([request[0], request[1]]) {
                request[1] ^= 1;
            }
            previous_id = Some([request[0], request[1]]);
            failure.stage = UdpStage::Send;
            if send(&socket, &request).await? != request.len() {
                return Err(io::ErrorKind::WriteZero.into());
            }
            failure.stage = UdpStage::Receive;
            let mut bytes = [0; 4096];
            loop {
                if Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let count = socket.recv(&mut bytes).await?;
                let reply = &mut bytes[..count];
                failure.response_bytes = Some(count as u16);
                failure.rcode = reply.get(3).map(|code| code & 15);
                failure.id_match = reply.get(..2).map(|id| id == &request[..2]);
                if failure.id_match == Some(false) {
                    diag.ignored_ids = diag.ignored_ids.saturating_add(1);
                    continue;
                }
                failure.stage = UdpStage::Answer;
                return answer(reply, &request).ok_or_else(|| io::ErrorKind::InvalidData.into());
            }
        };
        let outcome: Result<io::Result<()>, _> = timeout_at(deadline, exchange).await;
        let elapsed = attempt.elapsed();
        failure.elapsed_ms = elapsed.as_millis() as u64;
        let timed_out = match outcome {
            Ok(Ok(())) if Instant::now() < deadline => break Outcome::Ok,
            Ok(Err(error)) => {
                failure.errno = error.raw_os_error();
                error.kind() == io::ErrorKind::TimedOut || Instant::now() >= deadline
            }
            _ => true,
        };
        if !timed_out && diag.first_failure.is_none() && elapsed <= FAST_FAILURE {
            diag.first_failure = Some(failure);
            diag.retries = diag.retries.saturating_add(1);
            continue;
        }
        diag.failure = Some(failure);
        break if timed_out {
            Outcome::Timeout
        } else {
            Outcome::Failed
        };
    };
    let elapsed_ms = start.elapsed().as_millis() as u64;
    (Measurement { result, elapsed_ms }, diag)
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

    pub(super) fn assemble(
        budget: Duration,
        dns: Option<(Measurement, UdpDiagnostics)>,
        dns_tcp: Option<Measurement>,
        http: Option<Measurement>,
        previous: Option<Checks>,
    ) -> Self {
        let (dns, dns_udp) = dns.unzip();
        let mut checks = Checks {
            checked_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            budget_ms: budget.as_millis() as u64,
            dns,
            dns_udp,
            dns_tcp,
            relay: None,
            http,
            consecutive_failures: 0,
            unconfirmed: previous.and_then(|p| p.unconfirmed),
            window: None,
            resources: None,
        };
        if checks.failure().is_some() {
            checks.consecutive_failures =
                previous.map_or(1, |p| p.consecutive_failures.saturating_add(1));
        }
        checks
    }

    // A recovered round resets the failure counter. Keep what the failed
    // round measured, otherwise a slow second leaves no trace.
    pub(super) fn overruling(mut self, failed: Checks) -> Self {
        if self.failure().is_none()
            && let Some(reason) = failed.failure()
        {
            self.unconfirmed = Some(Unconfirmed {
                count: failed
                    .unconfirmed
                    .map_or(0, |earlier| earlier.count)
                    .saturating_add(1),
                at: failed.checked_at,
                reason,
                dns: failed.dns,
                dns_tcp: failed.dns_tcp,
                http: failed.http,
                resources: failed.resources,
            });
        }
        self
    }
}

pub(super) async fn check(
    cfg: &super::Intercept,
    proxy: &Endpoint,
    previous: Option<Checks>,
    budget: Duration,
) -> Checks {
    let dns_addr = (cfg.scope == Scope::Selected).then(|| (Ipv4Addr::LOCALHOST, PORTS[2]).into());
    check_with(dns_addr, proxy, PORTS[0], budget, previous).await
}

async fn check_with(
    dns_addr: Option<SocketAddr>,
    proxy: &Endpoint,
    port: u16,
    budget: Duration,
    previous: Option<Checks>,
) -> Checks {
    // Every stage gets the whole budget. Run back to back, a slow DNS answer
    // left HTTP only the remainder and one loaded second looked like an outage.
    let deadline = Instant::now() + budget;
    // The TCP diagnostic never decides the round. A healthy backend must not
    // mask a broken client-facing UDP path.
    let backend = async { Some(measure(deadline, dns_tcp(dns_addr?)).await) };
    let frontend = async {
        let retries = previous.and_then(|c| c.dns_udp).map_or(0, |d| d.retries);
        Some(dns(dns_addr?, deadline, retries, UdpSocket::send).await)
    };
    let request = measure(deadline, http(proxy, port));
    let (dns_tcp, dns, http) = tokio::join!(backend, frontend, request);
    Checks::assemble(budget, dns, dns_tcp, Some(http), previous)
}

#[cfg(test)]
#[path = "../../tests/unit/intercept_probe.rs"]
mod tests;
