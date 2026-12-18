//! A persistent datagram responder and a one-shot client for the network lab.
//! Report the source seen by the destination, including after an abrupt stop.
use std::{
    env, io,
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

fn main() -> io::Result<()> {
    let mut args = env::args().skip(1);
    let mode = args.next().expect("listen or query");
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
            let socket = UdpSocket::bind(if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            })?;
            socket.set_read_timeout(Some(Duration::from_secs(4)))?;
            socket.connect(addr)?;
            socket.send(b"ping")?;
            let n = socket.recv(&mut buf)?;
            println!("{}", String::from_utf8_lossy(&buf[..n]));
            Ok(())
        }
        _ => panic!("expected listen or query"),
    }
}
