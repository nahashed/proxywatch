#[cfg(target_os = "linux")]
pub(crate) mod guard;

use crate::runtime_text::message;
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tun {
    pub name: String,
    pub gateway: Vec<String>,
    pub routes: Vec<String>,
    #[serde(default)]
    pub kill_switch: bool,
}

fn overlaps(a: IpNet, b: IpNet) -> bool {
    a.contains(&b.addr()) || b.contains(&a.addr())
}

impl Tun {
    fn networks(&self) -> Result<Vec<IpNet>> {
        ensure!(
            (1..=15).contains(&self.name.len())
                && self.name != "lo"
                && self
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
                && (1..=2).contains(&self.gateway.len())
                && !self.routes.is_empty(),
            message!(tun_config)
        );
        let mut networks: Vec<IpNet> = Vec::new();
        let reserved = [
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/3",
            "::/96",
            "::ffff:0:0/96",
            "fe80::/10",
            "ff00::/8",
        ]
        .map(|cidr| cidr.parse::<IpNet>().expect("static CIDR"));
        let count = self.gateway.len();
        for (i, cidr) in self.gateway.iter().chain(&self.routes).enumerate() {
            let net = cidr.parse::<IpNet>().context(message!(tun_config))?;
            ensure!(
                !reserved.iter().any(|n| overlaps(*n, net)),
                message!(tun_config)
            );
            if i < count {
                ensure!(
                    !networks
                        .iter()
                        .any(|n| n.addr().is_ipv4() == net.addr().is_ipv4())
                        && !(net.addr().is_ipv4()
                            && net.prefix_len() < 31
                            && (net.addr() == net.network() || net.addr() == net.broadcast())),
                    message!(tun_config)
                );
            } else {
                ensure!(net.addr() == net.network(), message!(tun_config));
            }
            networks.push(net);
        }
        for v4 in [true, false] {
            let uses_family = |n: &IpNet| n.addr().is_ipv4() == v4;
            ensure!(
                networks[..count].iter().any(uses_family)
                    == networks[count..].iter().any(uses_family),
                message!(tun_config)
            );
        }
        networks.sort_unstable_by_key(IpNet::network);
        ensure!(
            networks.windows(2).all(|pair| !overlaps(pair[0], pair[1])),
            message!(tun_config)
        );
        Ok(networks)
    }

    pub fn validate(&self) -> Result<()> {
        self.networks().map(drop)
    }

    pub fn inbound(&self) -> Result<Value> {
        #[cfg(not(target_os = "linux"))]
        anyhow::bail!(message!(tun_access));
        #[cfg(target_os = "linux")]
        {
            let device = linux::preflight(&self.name, &self.networks()?)?;
            Ok(serde_json::json!({
                "tag":"tun", "protocol":"tun", "port":0,
                "settings":{
                    "name":self.name, "mtu":1500, "gateway":self.gateway,
                    "autoSystemRoutingTable":self.routes,
                    "autoOutboundsInterface":device
                }
            }))
        }
    }
}

#[cfg(any(target_os = "linux", test))]
mod linux {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    struct Route<'a> {
        device: &'a str,
        net: IpNet,
        via: IpAddr,
        flags: u32,
    }

    // /proc/net/route prints native-endian IPv4 words, ipv6_route uses network order.
    fn parse(line: &str, v4: bool) -> Option<Route<'_>> {
        let fields: Vec<_> = line.split_whitespace().collect();
        if v4 {
            let addr = |word: &str| {
                let ip = u32::from_str_radix(word, 16).ok()?;
                Some(IpAddr::V4(Ipv4Addr::from(ip.to_ne_bytes())))
            };
            Some(Route {
                device: fields.first()?,
                net: IpNet::with_netmask(addr(fields.get(1)?)?, addr(fields.get(7)?)?).ok()?,
                via: addr(fields.get(2)?)?,
                flags: u32::from_str_radix(fields.get(3)?, 16).ok()?,
            })
        } else {
            let addr = |word: &str| {
                let ip = u128::from_str_radix(word, 16).ok()?;
                Some(IpAddr::V6(Ipv6Addr::from(ip)))
            };
            Some(Route {
                device: fields.get(9)?,
                net: IpNet::new(
                    addr(fields.first()?)?,
                    u8::from_str_radix(fields.get(1)?, 16).ok()?,
                )
                .ok()?,
                via: addr(fields.get(4)?)?,
                flags: u32::from_str_radix(fields.get(8)?, 16).ok()?,
            })
        }
    }

    fn uplink(networks: &[IpNet], ipv4: &str, ipv6: &str) -> Result<String> {
        let mut selected = None;
        for (v4, rows) in [(true, ipv4), (false, ipv6)] {
            let mut found = false;
            for line in rows.lines().skip(usize::from(v4)) {
                let row = parse(line, v4).context(message!(tun_uplink))?;
                // Ignore down routes and the IPv6 unreachable default on lo.
                if row.flags & 0x201 != 1 {
                    continue;
                }
                ensure!(
                    !networks.iter().any(|net| net.contains(&row.via)),
                    message!(tun_conflict)
                );
                if row.net.prefix_len() == 0 {
                    // Xray binds all outbound sockets to one interface for both families.
                    ensure!(
                        !matches!(row.device, "lo" | "auto")
                            && selected.is_none_or(|old| old == row.device),
                        message!(tun_uplink)
                    );
                    selected = Some(row.device);
                    found = true;
                } else {
                    // An existing route with a lower metric can silently win over TUN.
                    ensure!(
                        !networks.iter().any(|net| overlaps(*net, row.net)),
                        message!(tun_conflict)
                    );
                }
            }
            ensure!(
                found || !networks.iter().any(|net| net.addr().is_ipv4() == v4),
                message!(tun_uplink)
            );
        }
        selected.map(str::to_owned).context(message!(tun_uplink))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn preflight(name: &str, networks: &[IpNet]) -> Result<String> {
        use socket2::{Domain, Socket, Type};
        use std::{fs, io::ErrorKind, path::Path};

        ensure!(
            crate::network::can_administer_network(),
            message!(tun_access)
        );
        fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/net/tun")
            .context(message!(tun_access))?;
        let interfaces = Path::new("/sys/class/net");
        ensure!(
            !interfaces
                .join(name)
                .try_exists()
                .context(message!(tun_access))?,
            message!(tun_conflict)
        );
        let ipv4 = fs::read_to_string("/proc/net/route").context(message!(tun_uplink))?;
        let ipv6 = match fs::read_to_string("/proc/net/ipv6_route") {
            Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
            other => other.context(message!(tun_uplink))?,
        };
        let device = uplink(networks, &ipv4, &ipv6)?;
        let interface = interfaces.join(&device);
        let flags = fs::read_to_string(interface.join("flags")).context(message!(tun_uplink))?;
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
            .context(message!(tun_uplink))?;
        ensure!(
            flags & 1 == 1
                && !interface
                    .join("tun_flags")
                    .try_exists()
                    .context(message!(tun_uplink))?,
            message!(tun_uplink)
        );
        for (v4, domain) in [(true, Domain::IPV4), (false, Domain::IPV6)] {
            if networks.iter().any(|net| net.addr().is_ipv4() == v4) {
                Socket::new(domain, Type::STREAM, None)
                    .and_then(|socket| socket.bind_device(Some(device.as_bytes())))
                    .context(message!(tun_uplink))?;
            }
        }
        Ok(device)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        const V4: &str = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\nwan0 00000000 010200C0 0003 0 0 0 00000000 0 0 0\nwan0 000200C0 00000000 0001 0 0 0 00FFFFFF 0 0 0";
        const V6: &str = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000001 wan0";

        #[test]
        fn outbound_interface_must_cover_all_families_without_conflicts() {
            let nets = ["198.51.100.0/24", "2001:db8:2::/64"].map(|cidr| cidr.parse().unwrap());
            assert_eq!(uplink(&nets, V4, V6).unwrap(), "wan0");
            assert!(uplink(&nets, V4, "").is_err());
            assert!(uplink(&nets, V4, &V6.replace("wan0", "wan1")).is_err());
            assert!(uplink(&nets, V4, &V6.replace("00000001 wan0", "00200200 lo")).is_err());
            assert!(uplink(&nets, &V4.replace("010200C0", "016433C6"), V6).is_err());
            assert!(uplink(&nets, &V4.replace("000200C0", "006433C6"), V6).is_err());
            assert!(uplink(&nets, "header\nunreadable", V6).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_switch_is_opt_in_and_requires_a_boolean() {
        let mut raw = serde_json::json!({"name":"pwtun0","gateway":["172.19.0.1/30"],"routes":["198.51.100.0/24"]});
        let legacy: Tun = serde_json::from_value(raw.clone()).unwrap();
        assert!(!legacy.kill_switch);
        raw["kill_switch"] = serde_json::json!(true);
        let guarded: Tun = serde_json::from_value(raw.clone()).unwrap();
        assert!(guarded.kill_switch);
        assert_ne!(guarded, legacy);
        raw["kill_switch"] = serde_json::json!("true");
        assert!(serde_json::from_value::<Tun>(raw).is_err());
    }

    #[test]
    fn requires_distinct_explicit_networks_and_matching_gateways() {
        let valid = Tun {
            name: "pwtun0".into(),
            kill_switch: false,
            gateway: vec!["172.19.0.1/30".into()],
            routes: vec!["198.51.100.0/24".into()],
        };
        valid.validate().unwrap();
        for bad in ["", "pwtun01234567890", "../wan0", "lo", "bad name"] {
            let mut tun = valid.clone();
            tun.name = bad.into();
            assert!(tun.validate().is_err());
        }
        for bad in [
            "0.0.0.0/0",
            "127.0.0.1/32",
            "169.254.0.0/16",
            "172.19.0.0/24",
            "198.51.100.1/24",
            "2001:db8::/32",
            "198.51.100.0",
        ] {
            let mut tun = valid.clone();
            tun.routes = vec![bad.into()];
            assert!(tun.validate().is_err());
        }
        for bad in [
            "172.19.0.1",
            "172.19.0.0/30",
            "172.19.0.3/30",
            "198.51.100.1/30",
        ] {
            let mut tun = valid.clone();
            tun.gateway = vec![bad.into()];
            assert!(tun.validate().is_err());
        }
        let mut tun = valid;
        tun.routes.push("198.51.100.1/32".into());
        assert!(tun.validate().is_err());
        tun.routes = vec!["198.51.100.0/24".into(), "2001:db8::/32".into()];
        tun.gateway.push("fd00:172:19::1/126".into());
        tun.validate().unwrap();
        tun.routes.clear();
        assert!(tun.validate().is_err());
    }
}
