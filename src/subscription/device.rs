// A local interface is an explicit grant to use the host network. Only
// manual_links may make this choice, never an imported proxy or a chain.
use super::{Node, Settings, valid_node_name};
use crate::runtime_text::{NodeResult, message, node_error, require};
use anyhow::{Result, ensure};
use serde_json::{Value, json};

pub(super) const PREFIX: &str = "interface://";

fn valid_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !matches!(name, "lo" | "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn bound(name: &str) -> Value {
    json!({
        "protocol":"freedom",
        "settings":{"domainStrategy":"ForceIP","finalRules":[
            {"action":"block","ip":crate::routing::PRIVATE_NETWORKS}
        ]},
        "streamSettings":{"sockopt":{"interface":name}}
    })
}

fn split(raw: &str) -> NodeResult<(&str, &str)> {
    require!(cfg!(target_os = "linux"), interface_linux);
    let (device, label) = raw
        .split_once('#')
        .ok_or_else(|| node_error!(interface_link))?;
    require!(valid_name(device), interface_link);
    Ok((device, label))
}

pub(super) fn parse(raw: &str) -> NodeResult<Node> {
    let (device, label) = split(raw)?;
    let name = crate::share_link::decode(label)?;
    require!(
        valid_node_name(&name) && !name.contains("://"),
        invalid_node_name
    );
    Ok(Node {
        name,
        outbound: bound(device),
    })
}

pub(crate) fn is_bound(outbound: &Value) -> bool {
    cfg!(target_os = "linux")
        && outbound["protocol"] == "freedom"
        && outbound["streamSettings"]["sockopt"]["interface"]
            .as_str()
            .is_some_and(|name| valid_name(name) && *outbound == bound(name))
}

fn links(settings: &Settings) -> impl Iterator<Item = &str> {
    settings
        .manual_links
        .iter()
        .filter_map(|s| s.trim().strip_prefix(PREFIX))
}

pub(crate) fn validate_for_save(settings: &Settings) -> Result<()> {
    for raw in links(settings) {
        let (dev, _) = split(raw)?;
        ensure!(
            std::path::Path::new("/sys/class/net").join(dev).is_dir(),
            message!(interface_missing)
        );
    }
    Ok(())
}

// Xray 26.7.28 silently continued on the default interface after a failed
// SO_BINDTODEVICE. Fail closed for unknown builds too. On hot updates check
// the running image, which can differ from a newer executable on disk.
pub(crate) fn require_core(settings: &Settings, pid: Option<u32>) -> Result<()> {
    if links(settings).next().is_some() {
        let path = pid.map(|pid| format!("/proc/{pid}/exe"));
        let binary = path.as_deref().unwrap_or(&settings.xray_binary);
        ensure!(
            crate::xray_binary::probe_binary(binary)
                .is_some_and(|(_, version)| version >= [26, 11, 9]),
            message!(interface_core)
        );
    }
    Ok(())
}

pub(crate) fn authorize(settings: &Settings, node: &Node) -> Result<()> {
    if node.outbound["protocol"] == "freedom" {
        ensure!(
            links(settings).any(|raw| parse(raw).is_ok_and(|approved| approved == *node)),
            message!(interface_link)
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_nodes_are_local_and_cannot_grant_arbitrary_socket_options() {
        assert!(crate::share_link::parse("interface://vpn0#Local").is_err());
        let mut outbound = bound("vpn0");
        assert!(crate::profile::validate_outbound(&outbound).is_err());
        assert_eq!(is_bound(&outbound), cfg!(target_os = "linux"));
        outbound["streamSettings"]["sockopt"]["mark"] = json!(1);
        assert!(!is_bound(&outbound));
        let node = Node {
            name: "Local".into(),
            outbound: bound("vpn0"),
        };
        assert!(authorize(&Settings::default(), &node).is_err());
        for dev in [
            "",
            "lo",
            ".",
            "..",
            "a/b",
            "a b",
            "vpn0:1",
            "a?b",
            "a@b",
            "1234567890123456",
        ] {
            assert!(!valid_name(dev));
        }
        for dev in ["awg0", "tun-us", "tun.foo_1"] {
            assert!(valid_name(dev));
        }
    }

    #[test]
    fn interface_links_validate_the_label_and_check_existence_on_save() {
        for raw in [
            "vpn0",
            "vpn0#",
            "vpn0#%0a",
            "vpn0#%ZZ",
            "vpn0#http%3A%2F%2Ftest",
        ] {
            assert!(parse(raw).is_err());
        }
        let node = parse("pw-test-noif0#Local%20VPN");
        if !cfg!(target_os = "linux") {
            assert!(node.is_err());
            return;
        }
        let node = node.unwrap();
        assert_eq!(node.name, "Local VPN");
        assert!(node.validated_hops().is_ok());
        let settings = Settings {
            manual_links: vec!["interface://pw-test-noif0#Local%20VPN".into()],
            ..Default::default()
        };
        assert!(authorize(&settings, &node).is_ok());
        assert!(settings.validate().is_ok());
        assert_eq!(
            settings.validate_for_save().unwrap_err().to_string(),
            message!(interface_missing)
        );
    }
}
