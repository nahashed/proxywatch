use super::*;
use std::net::SocketAddr;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase", deny_unknown_fields)]
pub enum DirectBypass {
    Mark {
        mark: u32,
    },
    Socks {
        socks: SocketAddr,
    },
    Fragment {
        #[serde(default)]
        fragment: Fragment,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Fragment {
    packets: String,
    length: String,
    interval: String,
}

impl Default for Fragment {
    fn default() -> Self {
        Self {
            packets: "tlshello".into(),
            length: "100-200".into(),
            interval: "10-20".into(),
        }
    }
}

fn range(value: &str, min: u16, max: u16) -> bool {
    let (a, b) = value.split_once('-').unwrap_or((value, value));
    let number = |s: &str| {
        s.parse::<u16>()
            .ok()
            .filter(|v| (min..=max).contains(v) && s.bytes().all(|x| x.is_ascii_digit()))
    };
    matches!((number(a), number(b)), (Some(a), Some(b)) if a <= b)
}

impl DirectBypass {
    pub(super) fn validate(&self, settings: &Settings) -> Result<()> {
        let valid = match self {
            Self::Mark { mark } => *mark != 0 && mark & 0x4000_0000 == 0,
            Self::Socks { socks } => {
                socks.ip().is_loopback()
                    && socks.port() != 0
                    && ![settings.http_port, settings.socks_port, settings.mixed_port]
                        .contains(&Some(socks.port()))
            }
            Self::Fragment { fragment } => {
                fragment.packets == "tlshello"
                    && range(&fragment.length, 1, 16384)
                    && range(&fragment.interval, 0, 1000)
            }
        };
        ensure!(valid, message!(invalid_direct_bypass));
        Ok(())
    }

    pub(super) fn configure(
        &self,
        limits: &[Value],
        rules: &mut Vec<Value>,
        outbounds: &mut Vec<Value>,
    ) {
        let mut exit = json!({"tag":"direct-dpi","protocol":"freedom",
            "settings":{"domainStrategy":"ForceIP","finalRules":limits}});
        match self {
            Self::Mark { mark } => exit["streamSettings"] = json!({"sockopt":{"mark":mark}}),
            Self::Socks { socks } => {
                // Xray ignores freedom.finalRules with dialerProxy in 26.11.9.
                // ForceIP first, then filter the actual numeric destination. An
                // unresolved name can never fall through to remote DNS.
                exit["settings"] = json!({"domainStrategy":"ForceIP"});
                exit["streamSettings"] = json!({"sockopt":{"dialerProxy":"dpi-filter"}});
                outbounds.push(json!({"tag":"dpi-filter","protocol":"loopback",
                    "settings":{"inboundTag":"dpi-resolved"}}));
                outbounds.push(json!({"tag":"dpi-local","protocol":"socks",
                    "settings":{"servers":[{"address":socks.ip(),"port":socks.port()}]}}));
                let rule = |tag: &str| json!({"type":"field","inboundTag":["dpi-resolved"],"outboundTag":tag});
                for limit in limits {
                    let mut entry = rule(if limit["action"] == "allow" {
                        "dpi-local"
                    } else {
                        "block"
                    });
                    entry["ip"] = limit["ip"].clone();
                    rules.push(entry);
                }
                let mut allow = rule("dpi-local");
                allow["ip"] = json!(["0.0.0.0/0", "::/0"]);
                rules.push(allow);
                rules.push(rule("block"));
            }
            Self::Fragment { fragment } => exit["settings"]["fragment"] = json!(fragment),
        }
        outbounds.push(exit);
    }
}
