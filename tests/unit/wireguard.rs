use super::*;
use crate::{
    config,
    storage::Paths,
    subscription::{self, Format, formats},
    test_fixtures,
};
use anyhow::Result;
use std::{fs, os::unix::fs::PermissionsExt};

fn fixture(n: u8) -> String {
    STANDARD.encode([n; 32])
}

fn check(node: &Node) -> Result<()> {
    let config = config::private_config(node, Some(18080), None)?;
    assert_eq!(config["outbounds"][0]["settings"]["noKernelTun"], true);
    test_fixtures::xray_accepts(&config)
}

#[test]
fn wireguard_import_copies_only_data_and_validates_every_peer() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("Private fixture.conf");
    let paths = Paths::resolve(Some(dir.path().to_owned()))?;
    let body = format!(
        "[Interface]\r\nPrivateKey = {} # canary\nAddress=10.0.0.2/24\nAddress=fd00::2/128\nMTU=1360\nDNS=canary.invalid\nPostUp = canary\n[Peer]\nPublicKey = {}\nPresharedKey={}\nEndpoint=127.0.0.1:50001\nPersistentKeepalive=25\nAllowedIPs = 0.0.0.0/0\n[Peer]\nEndpoint=[::1]:50002\nPublicKey = {}\nAllowedIPs=::/0\nPersistentKeepalive=off\n",
        fixture(1),
        fixture(2),
        fixture(3),
        fixture(4)
    );
    fs::write(&file, &body)?;
    import(&paths, &file)?;
    let saved = dir.path().join("settings.json");
    assert_eq!(fs::metadata(&saved)?.permissions().mode() & 0o777, 0o600);
    let bytes = fs::read(&saved)?;
    assert!(import(&paths, &file).is_err());
    for bad in [
        body.replace("AllowedIPs=::/0", ""),
        body.replace("MTU=1360", "MTU=canary"),
        body.replace("[Peer]", "PrivateKey = canary\n[Peer]"),
        body.replace("MTU=1360", "Jc=2"),
    ] {
        fs::write(&file, bad)?;
        let error = import(&paths, &file).unwrap_err().to_string();
        assert!(!error.contains("canary") && !error.contains(&fixture(1)));
        assert!(fs::read(&saved)? == bytes);
    }
    fs::remove_file(&file)?;
    let settings = paths.load_settings()?;
    let data = &settings.manual_links[0]
        .split_once("://")
        .unwrap()
        .1
        .split_once('#')
        .unwrap()
        .0;
    assert!(
        !crate::share_link::decode_base64(data)
            .unwrap()
            .contains("canary")
    );
    let nodes = subscription::manual_nodes(&settings)?;
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].name, "Private fixture");
    let cfg = &nodes[0].outbound["settings"];
    assert_eq!(cfg["mtu"], 1360);
    assert_eq!(cfg["address"].as_array().unwrap().len(), 2);
    assert_eq!(cfg["peers"].as_array().unwrap().len(), 2);
    assert_eq!(cfg["peers"][0]["keepAlive"], 25);
    assert_eq!(cfg["peers"][1]["keepAlive"], 0);
    assert!(cfg["peers"][0]["preSharedKey"] == fixture(3));
    check(&nodes[0])
}

#[test]
fn wireguard_links_and_mihomo_normalize_to_userspace() -> Result<()> {
    let private = fixture(255);
    let public = fixture(254);
    let psk = fixture(253);
    let link = format!(
        "wireguard://{}@[::1]:50003?publickey={public}&preSharedKey={psk}&address=10.0.0.3%2F32%2Cfd00::3%2F128&mtu=1360&reserved=1%2C2%2C3&keepAlive=25&allowedIPs=0.0.0.0/0,::/0#A",
        private.replace('/', "%2F")
    );
    let mihomo = format!(
        "proxies:\n  - name: A\n    type: wireguard\n    server: '::1'\n    port: 50003\n    private-key: '{private}'\n    public-key: '{public}'\n    pre-shared-key: '{psk}'\n    ip: 10.0.0.3/32\n    ipv6: fd00::3/128\n    reserved: [1, 2, 3]\n    persistent-keepalive: 25\n    mtu: 1360\n"
    );
    let parsed = subscription::parse(mihomo.as_bytes())?;
    assert_eq!(parsed.nodes.len(), 1);
    assert!(parsed.skipped.is_empty());
    let node = &parsed.nodes[0];
    let cfg = &node.outbound["settings"];
    assert_eq!(cfg["reserved"], json!([1, 2, 3]));
    assert!(cfg["secretKey"] == private && cfg["peers"][0]["publicKey"] == public);
    for uri in [&link, &link.replace("wireguard://", "wg://")] {
        let manual = formats::link_node(uri)?;
        assert!(manual == *node);
        let lists = formats::parse_body(STANDARD.encode(uri).as_bytes(), Format::Auto)?;
        assert!(lists.nodes.as_slice() == std::slice::from_ref(node));
        check(&manual)?;
    }
    check(node)
}

#[test]
fn wireguard_mihomo_peer_routes_and_cached_settings_are_strict() -> Result<()> {
    let profile = json!({"name":"A","type":"wireguard","ip":"10.0.0.2","private-key":fixture(1),
        "peers":[
            {"server":"127.0.0.1","port":50004,"public-key":fixture(2),"allowed-ips":["0.0.0.0/1"],"reserved":[1,2,3]},
            {"server":"::1","port":50005,"public-key":fixture(3),"allowed-ips":["128.0.0.0/1"],"reserved":[1,2,3]}]});
    let node = subscription::convert(&profile)?;
    check(&node)?;
    let mut broken = profile.clone();
    broken["peers"][1]["reserved"] = json!([3, 2, 1]);
    assert!(subscription::convert(&broken).is_err());
    broken = profile;
    broken["type"] = json!("hy2");
    broken["server"] = json!("127.0.0.1");
    broken["port"] = json!(1234);
    assert!(subscription::convert(&broken).is_err());

    for (path, value) in [
        ("/noKernelTun", json!(false)),
        ("/secretKey", json!("canary")),
        ("/mtu", json!(0)),
        ("/reserved", json!([0, 0, 256])),
        ("/address", json!(["10.0.0.2/99"])),
        ("/peers", json!([])),
        (
            "/peers/0/endpoint",
            json!("127.0.0.1:1\nprivate_key=canary"),
        ),
        ("/peers/0/endpoint", json!("bad:0")),
        ("/peers/0/allowedIPs", json!(["128.0.0.0/1"])),
        ("/peers/0/allowedIPs", json!(["10.0.0.2/44"])),
        ("/peers/0/publicKey", json!(fixture(3))),
        ("/peers/0/keepAlive", json!(65536)),
    ] {
        let mut bad = node.outbound.clone();
        *bad["settings"].pointer_mut(path).unwrap() = value;
        let error = validate_outbound(&bad).unwrap_err();
        assert!(!error.en.contains("canary") && !error.ru.contains("canary"));
    }
    Ok(())
}
