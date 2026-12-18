use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IN: u16 = 1;
const CNAME: u16 = 5;
pub(crate) const A: u16 = 1;
pub(crate) const AAAA: u16 = 28;

// RFC 8484 assigns each response to its own HTTP request, so the DNS ID is zero.
pub(crate) fn question(host: &str, kind: u16) -> Option<Vec<u8>> {
    let mut bytes = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    if !host.is_ascii() || host.len() > 253 {
        return None;
    }
    for label in host.split('.') {
        if !(1..=63).contains(&label.len()) {
            return None;
        }
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes.extend_from_slice(&kind.to_be_bytes());
    bytes.extend_from_slice(&IN.to_be_bytes());
    Some(bytes)
}

struct Packet<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Packet<'a> {
    fn read(&mut self, len: usize) -> Option<&'a [u8]> {
        let bytes = self.bytes.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(bytes)
    }

    fn word(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.read(2)?.try_into().ok()?))
    }

    fn name(&mut self) -> Option<String> {
        let mut name = String::new();
        let mut jump = self.pos;
        let mut resume = None;
        // Compression pointers must go backwards. Bound both expansion and traversal.
        for _ in 0..256 {
            let n = self.read(1)?[0];
            match n {
                0 => {
                    self.pos = resume.unwrap_or(self.pos);
                    return Some(name);
                }
                1..=63 => {
                    let label = self.read(n as usize)?;
                    if !label.is_ascii() || label.contains(&b'.') {
                        return None;
                    }
                    if !name.is_empty() {
                        name.push('.');
                    }
                    name.push_str(std::str::from_utf8(label).ok()?);
                    if name.len() > 253 {
                        return None;
                    }
                }
                192..=255 => {
                    let to = ((n as usize & 63) << 8) | self.read(1)?[0] as usize;
                    if to < 12 || to >= jump {
                        return None;
                    }
                    resume.get_or_insert(self.pos);
                    jump = to;
                    self.pos = to;
                }
                _ => return None,
            }
        }
        None
    }
}

// An empty, valid answer permits an AAAA query. Never trust unrelated glue records.
pub(crate) fn answer(bytes: &[u8], host: &str, kind: u16) -> Option<Option<(IpAddr, u32)>> {
    let mut packet = Packet { bytes, pos: 0 };
    // Require a complete, successful standard response with one question.
    if packet.word()? != 0 || packet.word()? & 0xfa4f != 0x8000 || packet.word()? != 1 {
        return None;
    }
    let count = packet.word()?;
    packet.read(4)?;
    if !packet.name()?.eq_ignore_ascii_case(host) || packet.word()? != kind || packet.word()? != IN
    {
        return None;
    }
    let mut aliases = Vec::new();
    let mut addresses = Vec::new();
    for _ in 0..count {
        let owner = packet.name()?;
        let typ = packet.word()?;
        if packet.word()? != IN {
            return None;
        }
        let ttl = u32::from_be_bytes(packet.read(4)?.try_into().ok()?);
        let ttl = if ttl > i32::MAX as u32 { 0 } else { ttl };
        let len = packet.word()? as usize;
        if typ == CNAME {
            let end = packet.pos + len;
            let target = packet.name()?;
            if packet.pos != end || target.is_empty() {
                return None;
            }
            aliases.push((owner, target, ttl));
        } else {
            let data = packet.read(len)?;
            if typ == kind {
                let ip = match typ {
                    A => Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).into(),
                    AAAA => Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into(),
                    _ => return None,
                };
                addresses.push((owner, ip, ttl));
            }
        }
    }
    let mut name = host;
    let mut lifetime = u32::MAX;
    for _ in 0..=16 {
        if let Some((_, next, ttl)) = aliases.iter().find(|(s, ..)| s.eq_ignore_ascii_case(name)) {
            name = next;
            lifetime = lifetime.min(*ttl);
        } else {
            let mut result = None;
            for (owner, ip, ttl) in addresses {
                if owner.eq_ignore_ascii_case(name) {
                    result.get_or_insert(ip);
                    lifetime = lifetime.min(ttl);
                }
            }
            return Some(result.map(|ip| (ip, lifetime)));
        }
    }
    None
}
