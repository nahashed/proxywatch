//! One direct retry for gateways that lose the first TCP data segment.
//! reqwest still owns TLS, hostname verification, headers and response limits.
use reqwest::{Url, blocking::ClientBuilder};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io,
    net::{Shutdown, TcpStream},
    os::unix::net::UnixListener,
    thread,
    time::{Duration, Instant},
};

const CONNECT: Duration = Duration::from_secs(8);
const IDLE: Duration = Duration::from_secs(20);

// reqwest has no per-socket TCP_MAXSEG hook. A single-use private Unix socket
// lets it negotiate TLS over the connected stream without exposing a TCP port.
pub(crate) fn retry(builder: ClientBuilder, url: &Url) -> io::Result<ClientBuilder> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("tls");
    let listener = UnixListener::bind(&path)?;
    listener.set_nonblocking(true)?;
    let url = url.clone();
    thread::Builder::new().spawn(move || -> io::Result<()> {
        let deadline = Instant::now() + CONNECT;
        let stream = loop {
            match listener.accept() {
                Ok((client, _)) => break client,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        };
        drop(listener);
        drop(dir);
        stream.set_read_timeout(Some(IDLE))?;
        stream.set_write_timeout(Some(IDLE))?;
        let remote = connect(&url, deadline)?;
        thread::scope(|scope| {
            scope.spawn(|| {
                let _ = io::copy(&mut &stream, &mut &remote);
                let _ = remote.shutdown(Shutdown::Write);
            });
            let _ = io::copy(&mut &remote, &mut &stream);
            let _ = stream.shutdown(Shutdown::Both);
        });
        Ok(())
    })?;
    Ok(builder.unix_socket(path))
}

fn connect(url: &Url, deadline: Instant) -> io::Result<TcpStream> {
    let addresses = url.socket_addrs(|| Some(443)).map_err(io::Error::other)?;
    for address in addresses {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let Ok(socket) = Socket::new(
            Domain::for_address(address),
            Type::STREAM,
            Some(Protocol::TCP),
        ) else {
            continue;
        };
        // Keep a small ClientHello across multiple segments. Only this one
        // connection changes its MSS. Proxy traffic keeps the negotiated MTU.
        socket.set_tcp_mss(192)?;
        if socket.connect_timeout(&address.into(), remaining).is_ok() {
            socket.set_read_timeout(Some(IDLE))?;
            socket.set_write_timeout(Some(IDLE))?;
            return Ok(socket.into());
        }
    }
    Err(io::ErrorKind::NotConnected.into())
}
