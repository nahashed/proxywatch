use super::*;
use crate::intercept::{Intercept, PORTS, Scope};
use serde_json::Value;

fn gateway(scope: Scope, udp: bool) -> Intercept {
    Intercept {
        interface: "lan0".into(),
        ipv4_only: false,
        sources: vec![],
        scope,
        udp,
        dns: Some("192.0.2.53".parse().unwrap()),
        min_available_mib: None,
        relay: Default::default(),
        probe: Default::default(),
    }
}

fn config(settings: &Settings) -> Result<Value> {
    let mut plan = Plan::prepare(settings, &[node("A", 4567)], &Registry::new())?;
    let (_, config) = plan.configure(settings, "/unused")?;
    if let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") {
        let root = tempfile::tempdir()?;
        let paths = Paths::resolve(Some(root.path().to_owned()))?;
        Api::new(&paths, &binary)?.check(&config)?;
    }
    Ok(config)
}

fn find(config: &Value, tag: &str) -> Value {
    config["inbounds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["tag"] == tag)
        .unwrap()
        .clone()
}

#[test]
fn selected_recovers_routed_names_and_uses_the_shared_selectors() -> Result<()> {
    let mut settings: Settings = serde_json::from_value(json!({
        "routing":{"default":"direct","block":["domain:blocked.test","port:25"],
            "proxy":["full:proxied.test","192.0.2.1/32"], "direct":["domain:plain.test"]},
        "services":[
            {"name":"service","own_route":true,"allow_direct":true,"domains":["full:service.test","2001:db8::/48"],
             "check_url":"https://service.test","interval_seconds":60},
            {"name":"probe","domains":["full:probe.test"],"check_url":"https://probe.test","interval_seconds":60}
        ]
    }))?;
    settings.intercept = Some(gateway(Scope::Selected, true));
    let config = config(&settings)?;
    let dns = &config["dns"];
    assert_eq!(
        dns["servers"][0],
        json!({
            "address":"fakedns", "domains":["domain:blocked.test","full:service.test","full:proxied.test"], "skipFallback":true
        })
    );
    assert_ne!(dns["disableFallbackIfMatch"], true);
    assert_eq!(dns["servers"][1]["address"], "192.0.2.53");
    assert_eq!(config["fakedns"][0]["ipPool"], "198.18.0.0/15");
    let ipv6 = crate::intercept::ipv6();
    if ipv6 {
        assert_eq!(config["fakedns"][1]["ipPool"], "fc00::/18");
    } else {
        assert!(config["fakedns"][1].is_null());
        assert_eq!(config["dns"]["queryStrategy"], "UseIPv4");
    }
    let rules = config["routing"]["rules"].as_array().unwrap();
    assert_eq!(dns["hosts"]["full:probe.proxywatch.invalid"], "192.0.2.1");
    assert_eq!(rules[2]["inboundTag"], json!(["gateway4-dns"]));
    let listener = find(&config, "gateway4-dns");
    assert_eq!(
        listener["settings"],
        json!({"network":"tcp","address":"192.0.2.53","port":53})
    );
    assert_eq!(listener["listen"], "127.0.0.1");
    assert_eq!(listener["port"], PORTS[2]);
    assert!(listener.get("streamSettings").is_none());
    assert_eq!(rules[2]["outboundTag"], "gateway-dns");
    assert_eq!(rules[3]["inboundTag"][0], dns["tag"]);
    assert_eq!(rules[3]["outboundTag"], "gateway-upstream");
    for (family, address) in [("4", "127.0.0.1"), ("6", "::1")] {
        if family == "6" && !ipv6 {
            continue;
        }
        for (protocol, port) in [("tcp", PORTS[0]), ("udp", PORTS[1])] {
            let tag = format!("gateway{family}-{protocol}");
            let entry = find(&config, &tag);
            assert_eq!(entry["listen"], address);
            assert_eq!(entry["port"], port);
            assert_eq!(entry["streamSettings"]["sockopt"]["tproxy"], "tproxy");
            assert_eq!(entry["streamSettings"]["sockopt"]["v6only"], family == "6");
            assert_eq!(entry["settings"]["followRedirect"], true);
            assert_eq!(entry["sniffing"]["destOverride"], json!(["fakedns"]));
            assert_ne!(entry["sniffing"]["routeOnly"], true);
            let targets = rules
                .iter()
                .filter(|rule| {
                    rule["inboundTag"]
                        .as_array()
                        .is_some_and(|tags| tags.contains(&json!(tag)))
                })
                .map(|rule| {
                    rule["balancerTag"]
                        .as_str()
                        .or_else(|| rule["outboundTag"].as_str())
                        .unwrap()
                })
                .collect::<Vec<_>>();
            assert_eq!(
                targets,
                [
                    "block", "block", "svc-0", "svc-0", "main", "main", "direct", "direct"
                ]
            );
        }
    }
    Ok(())
}

#[test]
fn ipv4_only_skips_gateway6_and_fake_ipv6_addresses() -> Result<()> {
    let settings: Settings = serde_json::from_value(json!({
        "routing":{"default":"direct","proxy":["full:proxied.test"]},
        "intercept":{"interface":"lan0","ipv4_only":true,"sources":["192.0.2.9/32"]}
    }))?;
    let cfg = config(&settings)?;
    assert_eq!(cfg["dns"]["queryStrategy"], "UseIPv4");
    assert_eq!(cfg["fakedns"].as_array().unwrap().len(), 1);
    assert_eq!(cfg["fakedns"][0]["ipPool"], "198.18.0.0/15");
    assert_eq!(find(&cfg, "gateway4-tcp")["listen"], "127.0.0.1");
    assert!(!cfg.to_string().contains("gateway6-"));
    Ok(())
}

#[test]
fn all_sniffs_for_routing_only_and_does_not_replace_dns() -> Result<()> {
    let settings = Settings {
        intercept: Some(gateway(Scope::All, true)),
        ..Settings::default()
    };
    let config = config(&settings)?;
    assert!(config.get("dns").is_none() && config.get("fakedns").is_none());
    for family in ["4", "6"] {
        if family == "6" && !crate::intercept::ipv6() {
            continue;
        }
        for (network, protocols) in [("tcp", json!(["http", "tls"])), ("udp", json!(["quic"]))] {
            let entry = find(&config, &format!("gateway{family}-{network}"));
            assert_eq!(entry["sniffing"]["destOverride"], protocols);
            assert_eq!(entry["sniffing"]["routeOnly"], true);
        }
    }
    Ok(())
}

#[test]
fn selected_without_domains_uses_the_system_resolver_and_honors_tcp_only() -> Result<()> {
    let mut intercept = gateway(Scope::Selected, false);
    intercept.dns = None;
    let mut settings = Settings {
        intercept: Some(intercept),
        ..Settings::default()
    };
    settings.routing.default = crate::routing::DefaultRoute::Direct;
    let config = config(&settings)?;
    assert_eq!(config["dns"]["servers"], json!(["localhost"]));
    assert!(
        config["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["settings"]["network"] != "udp")
    );
    Ok(())
}

#[test]
fn only_the_private_authenticated_check_can_reach_the_local_responder() -> Result<()> {
    for scope in [Scope::Selected, Scope::All] {
        let settings = Settings {
            intercept: Some(gateway(scope, true)),
            ..Settings::default()
        };
        let cfg = config(&settings)?;
        let probe = find(&cfg, "probe-gateway");
        assert_eq!(probe["listen"], "127.0.0.1");
        assert_eq!(probe["protocol"], "http");
        let account = &probe["settings"]["accounts"][0];
        assert!(!account["user"].as_str().unwrap().is_empty());
        assert!(!account["pass"].as_str().unwrap().is_empty());
        let rules = &cfg["routing"]["rules"];
        assert_eq!(rules[0]["inboundTag"], json!(["probe-gateway"]));
        assert_eq!(rules[0]["source"], json!(["127.0.0.1/32"]));
        assert_eq!(rules[0]["outboundTag"], "gateway-check");
        for index in [0, 1] {
            assert_eq!(rules[index]["ip"], json!(["127.0.0.2/32"]));
            assert_eq!(rules[index]["port"], "39121");
        }
        assert_eq!(rules[1]["outboundTag"], "block");
        let exit = cfg["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["tag"] == "gateway-check")
            .unwrap();
        assert_eq!(exit["settings"]["redirect"], "127.0.0.2:39121");
    }
    Ok(())
}
