use super::*;
use crate::test_fixtures;

#[test]
fn imports_only_concrete_supported_nodes_in_order() {
    let yaml = br#"
proxies:
  - {name: "TCP", type: vless, server: node.test, port: "443", uuid: "d3bd732d-0c6e-4b39-ac70-be96842fc0c0", tls: true, flow: xtls-rprx-vision, servername: sni.test, client-fingerprint: firefox, reality-opts: {public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", short-id: "0022"}}
  - {name: "Skip", type: direct, server: host, port: 1}
  - {name: "QUIC", type: hysteria2, server: quic.test, port: 443, password: example, sni: quic.test, alpn: [h3], obfs: salamander, obfs-password: sample, up: 10, down: "20 Mbps"}
rules: [MATCH,DIRECT]
"#;
    let result = parse(yaml).unwrap();
    assert_eq!(result.nodes.len(), 2);
    assert_eq!(result.skipped.len(), 1);
    let reality = &result.nodes[0].outbound["streamSettings"]["realitySettings"];
    assert_eq!(reality["shortId"], "0022");
    assert_eq!(reality["fingerprint"], "firefox");
    let transport = &result.nodes[1].outbound["streamSettings"];
    assert_eq!(transport["tlsSettings"]["alpn"], json!(["h3"]));
    assert_eq!(transport["hysteriaSettings"]["auth"], "example");
    assert_eq!(
        transport["finalmask"]["udp"][0]["settings"]["password"],
        "sample"
    );
    assert_eq!(transport["finalmask"]["quicParams"]["brutalUp"], "10 Mbps");
}

#[test]
fn hysteria_client_fingerprint_does_not_override_certificate_pinning() {
    let pin = "ac".repeat(32);
    for protocol in ["hysteria2", "hy2"] {
        let input = json!({"proxies":[{"name":"QUIC","server":"node.test","port":443,
            "type":protocol,"password":"example","client-fingerprint":"chrome","fingerprint":pin}]});
        let parsed = parse(&serde_json::to_vec(&input).unwrap()).unwrap();
        assert!(parsed.skipped.is_empty());
        let tls = &parsed.nodes[0].outbound["streamSettings"]["tlsSettings"];
        assert_eq!(tls["pinnedPeerCertSha256"], pin);
        assert!(tls.get("fingerprint").is_none());
    }
}

#[test]
fn saved_skip_reasons_follow_the_display_language() -> Result<()> {
    use crate::storage::{Paths, State};

    let subscription = parse(b"proxies: [{name: hidden, type: direct, port: 123}]")?;
    let mut snapshot: State = serde_json::from_value(json!({"skipped": ["legacy detail"]}))?;
    snapshot.skipped.extend(subscription.skipped);
    let directory = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(directory.path().into()))?;
    paths.save_state(&mut snapshot)?;
    let saved = paths.read_snapshot()?.skipped;
    assert_eq!(saved[0].text(Language::En), "legacy detail");
    for language in [Language::En, Language::Ru] {
        assert_eq!(
            saved[1].text(language),
            test_fixtures::messages(language)["missing_server"]
        );
    }
    Ok(())
}

#[test]
fn incompatible_nodes_and_malformed_yaml_do_not_disclose_values() {
    for extra in [
        "skip-cert-verify: true",
        "certificate: secret",
        "dialer-proxy: secret",
        "obfs: invalid",
        "ports: 8443-443",
    ] {
        let bytes = format!(
            "proxies: [{{name: secret, type: hysteria2, server: quic.test, port: 443, password: secret, {extra}}}]"
        );
        let result = parse(bytes.as_bytes()).unwrap();
        assert!(result.nodes.is_empty());
        assert_eq!(result.skipped.len(), 1);
        assert!(
            !serde_json::to_string(&result.skipped)
                .unwrap()
                .contains("secret")
        );
    }
    assert!(parse(b"proxies: []").unwrap().nodes.is_empty());
    let error = parse(b"proxies: [{{secret").err().unwrap().to_string();
    assert!(!error.contains("secret"));
}

#[test]
fn only_panel_notices_reject_refresh_without_echoing_profile_fields() {
    let message = "Подписка истекла";
    let body = format!(
        "proxies:\n  - {{name: '{message}', type: vless, server: 0.0.0.0, port: 1, uuid: secret}}\n  - {{name: Limit, server: 0.0.0.0, port: '1'}}"
    );
    let error = parse(body.as_bytes()).err().unwrap();
    assert_eq!(
        error.downcast_ref::<PanelNotices>().unwrap().0,
        [message, "Limit"]
    );
    assert!(error.to_string().contains(message));
    assert!(!error.to_string().contains("secret"));
    for name in [
        "secret\nmessage",
        "secret\u{202e}message",
        "https://test.invalid/secret",
    ] {
        let body = json!({"proxies":[{"name":name,"server":"0.0.0.0","port":1}]});
        let error = parse(body.to_string().as_bytes()).err().unwrap();
        assert!(!error.to_string().contains("secret"));
    }
}

#[test]
fn panel_notices_are_separate_from_usable_nodes_and_errors() -> Result<()> {
    let mut subscription = parse(
        br#"
proxies:
  - {name: Expired, type: hy2, server: 0.0.0.0, port: 1}
  - {name: Expired, type: hy2, server: quic.test, port: 443, password: example}
  - {name: invalid, type: direct, server: 0.0.0.0, port: 2}
"#,
    )?;
    assert_eq!(subscription.nodes.len(), 1);
    assert!(matches!(
        subscription.skipped[0],
        SkippedNode::Notice { index: 1, .. }
    ));
    for language in [Language::En, Language::Ru] {
        assert_eq!(
            subscription.skipped[0].text(language),
            test_fixtures::messages(language)["panel_notice"]
        );
    }
    assert_eq!(subscription.take_notices(), ["Expired"]);
    assert_eq!(subscription.skipped.len(), 1);
    assert!(matches!(
        subscription.skipped[0],
        SkippedNode::Entry { index: 3, .. }
    ));
    Ok(())
}

#[test]
fn mihomo_panel_profiles_include_transports_passwords_and_port_hopping() -> Result<()> {
    let yaml=br#"
proxies:
  - {name: reality-ok, type: vless, server: node.test, port: 443, uuid: d3bd732d-0c6e-4b39-ac70-be96842fc0c0, tls: true, flow: xtls-rprx-vision, servername: sni.test, client-fingerprint: chrome, reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: "0022"}}
  - {name: hy2-plain, type: hysteria2, server: node.test, port: 443, password: example}
  - {name: hybrid, type: vless, server: node.test, port: 443, uuid: d3bd732d-0c6e-4b39-ac70-be96842fc0c0, tls: true, reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, support-x25519mlkem768: true}}
  - {name: family, type: vless, server: node.test, port: 443, uuid: d3bd732d-0c6e-4b39-ac70-be96842fc0c0, tls: true, reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA}, ip-version: dual, smux: {enabled: false}}
  - {name: xhttp, type: vless, server: node.test, port: 443, uuid: d3bd732d-0c6e-4b39-ac70-be96842fc0c0, tls: true, reality-opts: {public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA}, network: xhttp, xhttp-opts: {path: /hello, x-padding-bytes: "100-200", reuse-settings: {max-concurrency: "1-2"}}}
  - {name: ws, type: vless, server: node.test, port: 443, uuid: d3bd732d-0c6e-4b39-ac70-be96842fc0c0, tls: true, network: ws, ws-opts: {path: /hello, max-early-data: 2048, headers: {Host: node.test}}}
  - {name: grpc, type: vless, server: node.test, port: 443, uuid: d3bd732d-0c6e-4b39-ac70-be96842fc0c0, tls: true, network: grpc, grpc-opts: {grpc-service-name: side}}
  - {name: hop, type: hy2, server: node.test, port: 443, password: example, obfs: salamander, obfs-password: fixture, ports: "443,8443-8445", hop-interval: 20}
  - {name: trojan, type: trojan, server: node.test, port: 443, password: example, network: ws, ws-opts: {v2ray-http-upgrade: true, path: /, headers: {Host: node.test}}}
  - {name: ss2022, type: ss, server: node.test, port: 443, cipher: 2022-blake3-aes-128-gcm, password: "AQEBAQEBAQEBAQEBAQEBAQ=="}
  - {name: Expired, type: vless, server: 0.0.0.0, port: 1}
  - {name: insecure, type: trojan, server: node.test, port: 443, password: example, skip-cert-verify: true}
"#;
    let parsed = parse(yaml)?;
    assert_eq!(parsed.nodes.len(), 10);
    assert!(matches!(
        parsed.skipped.as_slice(),
        [
            SkippedNode::Warning { index: 6, .. },
            SkippedNode::Warning { index: 7, .. },
            SkippedNode::Warning { index: 9, .. },
            SkippedNode::Notice { index: 11, .. },
            SkippedNode::Entry { index: 12, .. }
        ]
    ));
    for node in &parsed.nodes {
        let mut config = crate::config::private_config(node, Some(18080), None)?;
        if let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") {
            crate::profile::adapt_udp_hop(&mut config, &binary);
        }
        test_fixtures::xray_accepts(&config)?;
    }
    assert_eq!(
        parsed.nodes[4].outbound["streamSettings"]["xhttpSettings"]["extra"]["xPaddingBytes"],
        "100-200"
    );
    assert_eq!(
        parsed.nodes[5].outbound["streamSettings"]["wsSettings"]["path"],
        "/hello?ed=2048"
    );
    let udp = &parsed.nodes[7].outbound["streamSettings"]["finalmask"]["udp"];
    assert_eq!(udp[0]["type"], "salamander");
    assert_eq!(udp[1]["settings"]["interval"], "20");
    assert_eq!(
        parsed.nodes[8].outbound["streamSettings"]["network"],
        "httpupgrade"
    );
    Ok(())
}

#[test]
fn unknown_mihomo_fields_warn_without_disclosing_values() {
    let mut value = json!({"name":"one","type":"hy2","port":443,"server":"example.org","password":"test","future-key":"private-canary"});
    assert!(convert(&value).is_ok());
    let issues = warnings(&value);
    assert_eq!(issues.len(), 1);
    assert!(!issues[0].en.contains("private-canary"));
    for (key, invalid) in [
        ("plugin", json!("test")),
        ("allowInsecure", json!(true)),
        ("ports", json!("1-0")),
        ("hop-interval", json!(3)),
    ] {
        value[key] = invalid;
        assert!(convert(&value).is_err());
        value.as_object_mut().unwrap().remove(key);
    }
}

#[test]
fn xhttp_download_inherits_security_and_rejects_unsafe_overrides() -> Result<()> {
    let mut value = json!({
        "name":"split", "type":"vless", "server":"node.test","port":"443",
        "uuid":"d3bd732d-0c6e-4b39-ac70-be96842fc0c0","tls":true,"network":"xhttp",
        "xhttp-opts":{"path":"/up","mode":"packet-up","download-settings":{
            "path":"/down","server":"edge.test","servername":"edge.test"
        }}
    });
    let node = convert(&value)?;
    let down = &node.outbound["streamSettings"]["xhttpSettings"]["extra"]["downloadSettings"];
    assert_eq!(down["tlsSettings"]["serverName"], "edge.test");
    assert_eq!(down["xhttpSettings"]["path"], "/down");
    test_fixtures::xray_accepts(&crate::config::private_config(&node, Some(18080), None)?)?;
    value["xhttp-opts"]["download-settings"]["skip-cert-verify"] = json!(true);
    assert!(convert(&value).is_err());
    Ok(())
}

#[test]
fn fallback_preserves_agent_and_appends_manual_nodes() -> Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
        thread,
    };
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let base = format!("http://{}", listener.local_addr()?);
    let settings = Settings {
        subscription_url: format!("{base}/first"),
        fallback_subscription_urls: vec![
            format!("{base}/empty"),
            format!("{base}/second"),
            format!("{base}/unused"),
        ],
        manual_links: vec!["hy2://fixture@host.example:443#Manual".into()],
        subscription_user_agent: Some("fixture/123".into()),
        ..Default::default()
    };
    validate_sources(&settings)?;
    let server = thread::spawn(move || -> Result<()> {
        for (path, status, body) in [
            ("first", "503 Service Unavailable", ""),
            ("empty", "200 OK", "proxies: []"),
            ("second", "200 OK", "hy2://fixture@node.test:443#Remote"),
        ] {
            let (mut connection, _) = listener.accept()?;
            connection.set_read_timeout(Some(Duration::from_secs(5)))?;
            let request = BufReader::new(&connection)
                .lines()
                .map_while(std::result::Result::ok)
                .take_while(|l| !l.is_empty())
                .collect::<Vec<_>>();
            assert_eq!(request[0], format!("GET /{path} HTTP/1.1"));
            assert!(
                request
                    .iter()
                    .any(|h| h.eq_ignore_ascii_case("user-agent: fixture/123"))
            );
            write!(
                connection,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )?;
        }
        Ok(())
    });
    let parsed = load(&settings)?;
    assert_eq!(
        parsed
            .nodes
            .iter()
            .map(|n| n.name.as_str())
            .collect::<Vec<_>>(),
        ["Remote", "Manual"]
    );
    server.join().unwrap()?;
    Ok(())
}

#[test]
fn manual_links_work_offline_and_all_origins_obey_hwid_rules() -> Result<()> {
    let mut settings = Settings {
        manual_links: vec!["hy2://fixture@host.test:443#Offline".into()],
        ..Default::default()
    };
    validate_sources(&settings)?;
    assert_eq!(load(&settings)?.nodes[0].name, "Offline");
    settings.subscription_url = "https://example.invalid/main".into();
    settings.subscription_hwid = crate::subscription_identity::HwidMode::Toggle(true);
    settings.fallback_subscription_urls = vec!["http://example.invalid/second".into()];
    assert!(validate_sources(&settings).is_err());
    settings.fallback_subscription_urls = vec![settings.subscription_url.clone()];
    assert!(validate_sources(&settings).is_err());
    settings.fallback_subscription_urls = vec!["https://example.invalid/second".into()];
    validate_sources(&settings)?;
    Ok(())
}

#[test]
fn profile_warnings_retain_valid_links_without_leaking_secrets() -> Result<()> {
    let settings = Settings {
        manual_links: vec![
            "trojan://private-canary@node.test:443?fp=randomized#First".into(),
            "trojan://private-canary@node.test:443#Second".into(),
            "trojan://private-canary@node.test:443?fp=chrome#Third".into(),
        ],
        ..Default::default()
    };
    let data = load(&settings)?;
    assert_eq!(data.nodes.len(), 3);
    assert!(matches!(
        data.skipped.as_slice(),
        [
            SkippedNode::Warning { index: 1, .. },
            SkippedNode::Warning { index: 2, .. }
        ]
    ));
    for entry in &data.skipped {
        assert_ne!(entry.text(Language::En), entry.text(Language::Ru));
        assert!(!entry.text(Language::En).contains("private-canary"));
        assert!(!entry.text(Language::Ru).contains("private-canary"));
    }
    assert_eq!(
        data.nodes[0].outbound["streamSettings"]["tlsSettings"]["fingerprint"],
        "randomized"
    );
    assert!(
        data.nodes[1].outbound["streamSettings"]["tlsSettings"]
            .get("fingerprint")
            .is_none()
    );
    let saved: Subscription = serde_json::from_slice(&serde_json::to_vec(&data)?)?;
    assert_eq!(
        serde_json::to_value(&saved.skipped)?,
        serde_json::to_value(&data.skipped)?
    );
    Ok(())
}

#[test]
fn disabled_certificate_checks_offer_a_safe_subscription_hint() -> Result<()> {
    for &field in mihomo_fields::DISABLED_ONLY {
        let mut profile = json!({"name":"private-node","type":"trojan","server":"example.invalid",
            "port":443,"password":"private-value",field:true});
        let parsed = parse_proxies(std::iter::once(Ok(profile.clone())))?;
        assert!(parsed.nodes.is_empty());
        let [SkippedNode::Entry { reason, .. }] = parsed.skipped.as_slice() else {
            panic!("expected a skipped profile");
        };
        for language in [Language::En, Language::Ru] {
            let text = reason.text(language);
            assert!(text.contains(field) && text.contains("Remnawave") && text.contains("/json"));
            assert!(!text.contains("private-"));
        }
        profile[field] = json!(false);
        assert_eq!(parse_proxies(std::iter::once(Ok(profile)))?.nodes.len(), 1);
    }
    Ok(())
}
