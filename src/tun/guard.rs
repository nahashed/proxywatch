// Install independent routes in the main Linux routing table. Do not remove
// them in Drop: an unexpected monitor exit must leave the network blocked.
use super::{IpNet, Tun, message};
use anyhow::{Context, Result, ensure};
use nix::libc;
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    io::{self, Read},
    net::IpAddr,
    path::Path,
    time::Duration,
};

const PROTOCOL: u8 = 253;

pub(crate) struct Guard {
    routes: Vec<IpNet>,
    metric: u32,
}

impl Guard {
    pub fn install(directory: &Path, tun: &Tun) -> Result<Self> {
        let guard = Self {
            routes: tun
                .routes
                .iter()
                .map(|cidr| cidr.parse())
                .collect::<Result<_, _>>()
                .context(message!(tun_config))?,
            metric: metric(&directory.canonicalize()?),
        };
        let mut added = Vec::new();
        for &net in &guard.routes {
            match change(net, guard.metric, true) {
                Ok(()) => added.push(net),
                Err(error)
                    if error.raw_os_error() == Some(libc::EEXIST)
                        && installed(net, guard.metric).unwrap_or(false) => {}
                Err(_) => {
                    // Roll back this attempt only. Keep guards from a prior crash.
                    for previous in added {
                        let _ = change(previous, guard.metric, false);
                    }
                    anyhow::bail!(message!(tun_guard_install));
                }
            }
        }
        Ok(guard)
    }

    pub fn clear(self) -> Result<()> {
        let mut failed = false;
        for net in self.routes {
            if let Err(error) = change(net, self.metric, false) {
                failed |= !matches!(error.raw_os_error(), Some(libc::ESRCH | libc::ENOENT));
            }
        }
        ensure!(!failed, message!(tun_guard_remove));
        Ok(())
    }
}

// A restart in the same state directory can adopt its own routes. Give other
// instances separate priorities, always worse than the automatic TUN route.
fn metric(directory: &Path) -> u32 {
    use ring::digest::{SHA256, digest};
    let hash = digest(&SHA256, directory.as_os_str().as_encoded_bytes());
    4096 + (u32::from_be_bytes(hash.as_ref()[..4].try_into().unwrap()) & 0x3fff_ffff)
}

fn packet(net: IpNet, metric: u32, operation: u16) -> Vec<u8> {
    let flags = libc::NLM_F_REQUEST
        | match operation {
            libc::RTM_NEWROUTE => libc::NLM_F_ACK | libc::NLM_F_CREATE | libc::NLM_F_EXCL,
            libc::RTM_DELROUTE => libc::NLM_F_ACK,
            _ => libc::NLM_F_DUMP,
        };
    // nlmsghdr followed by rtmsg. Scalar fields use host byte order and
    // address attributes use network order. All attributes here align to 4.
    let mut bytes = vec![0u8; 28];
    bytes[4..6].copy_from_slice(&operation.to_ne_bytes());
    bytes[6..8].copy_from_slice(&(flags as u16).to_ne_bytes());
    bytes[8..12].copy_from_slice(&1u32.to_ne_bytes());
    bytes[16] = if net.addr().is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    } as u8;
    if operation != libc::RTM_GETROUTE {
        bytes[17] = net.prefix_len();
        bytes[20] = libc::RT_TABLE_MAIN;
        bytes[21] = PROTOCOL;
        bytes[23] = libc::RTN_UNREACHABLE;
        let mut attr = |kind: u16, data: &[u8]| {
            bytes.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
            bytes.extend_from_slice(&kind.to_ne_bytes());
            bytes.extend_from_slice(data);
        };
        match net.addr() {
            IpAddr::V4(ip) => attr(libc::RTA_DST, &ip.octets()),
            IpAddr::V6(ip) => attr(libc::RTA_DST, &ip.octets()),
        }
        attr(libc::RTA_PRIORITY, &metric.to_ne_bytes());
    }
    let len = bytes.len() as u32;
    bytes[..4].copy_from_slice(&len.to_ne_bytes());
    bytes
}

fn request(net: IpNet, metric: u32, operation: u16) -> io::Result<Socket> {
    let socket = Socket::new(
        Domain::from(libc::AF_NETLINK),
        Type::RAW,
        Some(Protocol::from(libc::NETLINK_ROUTE)),
    )?;
    socket.set_read_timeout(Some(Duration::from_secs(2)))?;
    socket.send(&packet(net, metric, operation))?;
    Ok(socket)
}

fn change(net: IpNet, metric: u32, add: bool) -> io::Result<()> {
    let operation = if add {
        libc::RTM_NEWROUTE
    } else {
        libc::RTM_DELROUTE
    };
    let mut socket = request(net, metric, operation)?;
    let mut reply = [0u8; 128];
    if socket.read(&mut reply)? < 20
        || u16::from_ne_bytes([reply[4], reply[5]]) as i32 != libc::NLMSG_ERROR
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // An ACK is NLMSG_ERROR with a zero error code.
    match i32::from_ne_bytes(reply[16..20].try_into().unwrap()) {
        0 => Ok(()),
        error => Err(io::Error::from_raw_os_error(error.saturating_neg())),
    }
}

// EEXIST alone could mean a foreign route, including a throw route which
// would permit fallback. Verify the exact kernel entry before adopting it.
fn installed(net: IpNet, metric: u32) -> io::Result<bool> {
    let mut socket = request(net, metric, libc::RTM_GETROUTE)?;
    let mut buffer = vec![0u8; 65536];
    loop {
        let size = socket.read(&mut buffer)?;
        let mut data = &buffer[..size];
        while data.len() >= 16 {
            let len = u32::from_ne_bytes(data[..4].try_into().unwrap()) as usize;
            if !(16..=data.len()).contains(&len) {
                return Ok(false);
            }
            let kind = u16::from_ne_bytes([data[4], data[5]]);
            if kind != libc::RTM_NEWROUTE {
                return Ok(false);
            }
            if matches_route(&data[16..len], net, metric) {
                return Ok(true);
            }
            let Some(rest) = data.get(len.next_multiple_of(4)..) else {
                return Ok(false);
            };
            data = rest;
        }
        if size == 0 || !data.is_empty() {
            return Ok(false);
        }
    }
}

fn matches_route(route: &[u8], net: IpNet, metric: u32) -> bool {
    if route.len() < 12
        || route[1] != net.prefix_len()
        || route[2] != 0
        || route[4] != libc::RT_TABLE_MAIN
        || route[5] != PROTOCOL
        || route[7] != libc::RTN_UNREACHABLE
    {
        return false;
    }
    let mut attrs = &route[12..];
    let (mut destination, mut priority) = (false, false);
    while attrs.len() >= 4 {
        let len = u16::from_ne_bytes([attrs[0], attrs[1]]) as usize;
        let Some(value) = attrs.get(4..len) else {
            return false;
        };
        match u16::from_ne_bytes([attrs[2], attrs[3]]) {
            libc::RTA_DST => {
                destination = match net.addr() {
                    IpAddr::V4(ip) => value == ip.octets(),
                    IpAddr::V6(ip) => value == ip.octets(),
                }
            }
            libc::RTA_PRIORITY => priority = value == metric.to_ne_bytes(),
            _ => {}
        }
        let Some(rest) = attrs.get(len.next_multiple_of(4)..) else {
            return false;
        };
        attrs = rest;
    }
    destination && priority
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restart_matches_only_the_same_instance_network_and_route_kind() {
        let priority = metric(Path::new("/data/one"));
        let other = metric(Path::new("/data/two"));
        assert!(priority >= 4096);
        for cidr in ["198.51.100.0/24", "2001:db8:2::/64"] {
            let net = cidr.parse().unwrap();
            let mut msg = packet(net, priority, libc::RTM_NEWROUTE);
            let route = &mut msg[16..];
            assert!(matches_route(route, net, priority));
            assert!(!matches_route(route, net, other));
            assert!(!matches_route(&route[..route.len() - 1], net, priority));
            route[5] = libc::RTPROT_STATIC;
            assert!(!matches_route(route, net, priority));
            route[5] = PROTOCOL;
            route[7] = libc::RTN_THROW;
            assert!(!matches_route(route, net, priority));
        }
    }
}
