//! Datagram probes and an isolated DNS-over-HTTPS fixture for the gateway lab.
use std::{
    env,
    io::{self, BufRead, Read, Write},
    net::{SocketAddr, UdpSocket},
    time::Duration,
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

// Each datagram has its own source port, so Xray cannot reuse a previous
// association. Verify every answer, including its apparent source via connect.
fn flood(addr: SocketAddr) -> io::Result<()> {
    for i in 0..4200u16 {
        let socket = UdpSocket::bind(("0.0.0.0", 10000 + i))?;
        socket.connect(addr)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut query = i.to_be_bytes().to_vec();
        query.extend_from_slice(b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00");
        let proxied = i.is_multiple_of(2);
        if proxied {
            query.extend_from_slice(format!("\x04{i:04}\x07proxied").as_bytes());
        } else {
            query.extend_from_slice(b"\x08ordinary");
        }
        query.extend_from_slice(b"\x04test\x00\x00\x01\x00\x01");
        socket.send(&query)?;
        let mut reply = [0; 512];
        let n = socket
            .recv(&mut reply)
            .unwrap_or_else(|err| panic!("query {i}: {err}"));
        assert!(
            n >= query.len() + 16 && reply[..2] == query[..2] && reply[3] & 15 == 0,
            "query {i}"
        );
        assert_eq!(&reply[6..8], &[0, 1]);
        assert_eq!(&reply[n - 6..n - 4], &[0, 4]);
        let ip = &reply[n - 4..n];
        if proxied {
            assert!(matches!(ip, [198, 18 | 19, _, _]), "query {i}: {ip:?}");
        } else {
            assert_eq!(ip, &[9, 9, 9, 2], "query {i}");
        }
    }
    println!("PASS: 4200 DNS queries with distinct UDP source ports");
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
        _ => panic!("expected listen, query, doh or flood"),
    }
}
