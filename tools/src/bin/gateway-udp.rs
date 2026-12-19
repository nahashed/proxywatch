//! Datagram probes and an isolated DNS-over-HTTPS fixture for the gateway lab.
use std::{
    env,
    io::{self, BufRead, Read, Write},
    net::{SocketAddr, UdpSocket},
    thread,
    time::{Duration, Instant},
};

fn client(addr: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.set_read_timeout(Some(Duration::from_secs(4)))?;
    socket.connect(addr)?;
    Ok(socket)
}

// socat terminates TLS in the outside namespace. Relay curl's DoH POST to
// the same real DNS server that the gateway would otherwise intercept.
fn doh(addr: SocketAddr) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut length = None;
    for line in input.by_ref().lines() {
        let line = line?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse::<usize>().ok();
        }
    }
    let mut bytes = [0; 4096];
    let count = length
        .filter(|n| (12..=bytes.len()).contains(n))
        .expect("DNS message");
    input.read_exact(&mut bytes[..count])?;
    let socket = client(addr)?;
    socket.send(&bytes[..count])?;
    let n = socket.recv(&mut bytes)?;
    let mut output = io::stdout().lock();
    write!(
        output,
        "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {n}\r\nConnection: close\r\n\r\n"
    )?;
    output.write_all(&bytes[..n])
}

// Connected sockets verify the apparent source of each answer, even when
// the gateway sends a locally generated DNS error.
struct Query {
    socket: UdpSocket,
    id: u16,
    size: usize,
    slow: bool,
}

impl Query {
    fn send(socket: UdpSocket, id: u16, slow: bool) -> io::Result<Self> {
        let mut query = id.to_be_bytes().to_vec();
        query.extend_from_slice(b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00");
        if slow {
            query.extend_from_slice(format!("\x04{id:04}\x04slow\x07example").as_bytes());
        } else if id.is_multiple_of(2) {
            query.extend_from_slice(format!("\x04{id:04}\x07proxied\x04test").as_bytes());
        } else {
            query.extend_from_slice(b"\x08ordinary\x04test");
        }
        query.extend_from_slice(b"\x00\x00\x01\x00\x01");
        socket.send(&query)?;
        Ok(Self {
            socket,
            id,
            size: query.len(),
            slow,
        })
    }

    fn expect(self, deadline: Instant) -> io::Result<()> {
        let id = self.id;
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "DNS deadline expired for query {id}");
        self.socket.set_read_timeout(Some(left))?;
        let mut reply = [0; 512];
        let n = self
            .socket
            .recv(&mut reply)
            .unwrap_or_else(|err| panic!("query {id}: {err}"));
        assert!(
            n >= 12 && reply[..2] == id.to_be_bytes() && reply[2] & 0x80 != 0,
            "query {id}"
        );
        if self.slow {
            assert_eq!(reply[3] & 15, 2, "expected SERVFAIL for query {id}");
            return Ok(());
        }
        assert!(n >= self.size + 16 && reply[3] & 15 == 0, "query {id}");
        assert_eq!(&reply[6..8], &[0, 1]);
        assert_eq!(&reply[n - 6..n - 4], &[0, 4]);
        let ip = &reply[n - 4..n];
        if id.is_multiple_of(2) {
            assert!(matches!(ip, [198, 18 | 19, _, _]), "query {id}: {ip:?}");
        } else {
            assert_eq!(ip, &[9, 9, 9, 2], "query {id}");
        }
        Ok(())
    }
}

// Each datagram has its own source port, so Xray cannot reuse a previous
// association.
fn flood(addr: SocketAddr) -> io::Result<()> {
    for i in 0..4200u16 {
        let socket = UdpSocket::bind(("0.0.0.0", 10000 + i))?;
        socket.connect(addr)?;
        Query::send(socket, i, false)?.expect(Instant::now() + Duration::from_secs(2))?;
    }
    println!("PASS: 4200 DNS queries with distinct UDP source ports");
    Ok(())
}

fn overload(addr: SocketAddr) -> io::Result<()> {
    // Pre-bind the clients. Send the entire burst before reading any reply.
    let clients = (0..150)
        .map(|_| client(addr))
        .collect::<io::Result<Vec<_>>>()?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut burst = Vec::new();
    for (id, socket) in (5000..).zip(clients) {
        burst.push(Query::send(socket, id, false)?);
    }
    for query in burst {
        query.expect(deadline)?;
    }
    println!("PASS: 150 concurrent DNS answers, selected and ordinary");

    // The outside resolver never answers these names. Check both routes
    // throughout the load, not only after the pending requests have drained.
    let start = Instant::now();
    let mut pending = Vec::new();
    for i in 0..80u16 {
        let at = start + Duration::from_millis(125 * u64::from(i));
        thread::sleep(at.saturating_duration_since(Instant::now()));
        pending.push(Query::send(client(addr)?, 6000 + i, true)?);
        if i.is_multiple_of(4) {
            let selected = Query::send(client(addr)?, 7000 + i, false)?;
            let ordinary = Query::send(client(addr)?, 7001 + i, false)?;
            let deadline = at + Duration::from_secs(1);
            selected.expect(deadline)?;
            ordinary.expect(deadline)?;
        }
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    for query in pending {
        query.expect(deadline)?;
    }
    println!("PASS: 80 unanswered names returned SERVFAIL, 40 controls passed");
    Ok(())
}

fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let mode = args.next().expect("mode");
    let addr: SocketAddr = args.next().expect("address").parse().expect("IP:port");
    let mut buf = [0; 64];
    match mode.as_str() {
        "listen" => {
            let socket = UdpSocket::bind(addr)?;
            loop {
                let (n, peer) = socket.recv_from(&mut buf)?;
                if &buf[..n] == b"ping" {
                    socket.send_to(peer.ip().to_string().as_bytes(), peer)?;
                }
            }
        }
        "query" => {
            let socket = client(addr)?;
            socket.send(b"ping")?;
            let n = socket.recv(&mut buf)?;
            println!("{}", String::from_utf8_lossy(&buf[..n]));
            Ok(())
        }
        "doh" => doh(addr),
        "flood" => flood(addr),
        "overload" => overload(addr),
        _ => panic!("expected listen, query, doh, flood or overload"),
    }
}
