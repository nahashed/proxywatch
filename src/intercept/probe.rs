//! Probe the shared Xray locally. A slow WAN, a blocked web site or a failed
//! provider must not be mistaken for a broken interception engine.
use super::{PORTS, Reason, Scope, xray};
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
    net::{TcpListener, TcpStream},
    time::timeout,
};

const BUDGET: Duration = Duration::from_millis(1500);

async fn dns(addr: SocketAddr) -> Option<()> {
    let mut socket = TcpStream::connect(addr).await.ok()?;
    let mut request = wire::question(xray::DNS_NAME, wire::A)?;
    let token = generate::<[u8; 2]>(&SystemRandom::new()).ok()?.expose();
    request[..2].copy_from_slice(&token);
    socket.write_u16(request.len() as u16).await.ok()?;
    socket.write_all(&request).await.ok()?;
    let mut bytes = [0; 512];
    let count = usize::from(socket.read_u16().await.ok()?);
    socket.read_exact(bytes.get_mut(..count)?).await.ok()?;
    if count < 12 || bytes[..2] != token {
        return None;
    }
    // The DoH decoder expects a zero ID after matching the DNS response.
    bytes[..2].fill(0);
    let (address, _) = wire::answer(&bytes[..count], xray::DNS_NAME, wire::A)??;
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

pub(super) async fn check(scope: Scope, proxy: &Endpoint) -> Result<(), Reason> {
    check_with(scope, proxy, PORTS[0], BUDGET).await
}

async fn check_with(
    scope: Scope,
    proxy: &Endpoint,
    port: u16,
    budget: Duration,
) -> Result<(), Reason> {
    let mut stage = Reason::Dns;
    // A single deadline covers connect, upload and all reads, even if a
    // peer sends one byte at a time. Dropping the future closes the sockets.
    let result = timeout(budget, async {
        if scope == Scope::Selected {
            dns((xray::ORIGIN.parse::<Ipv4Addr>().ok()?, PORTS[2]).into()).await?;
        }
        stage = Reason::Request;
        http(proxy, port).await
    })
    .await;
    result.ok().flatten().ok_or(stage)
}

#[cfg(test)]
#[path = "../../tests/unit/intercept_probe.rs"]
mod tests;
