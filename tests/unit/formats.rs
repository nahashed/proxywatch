use super::*;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};

#[test]
fn links_and_wrapped_lists_support_unicode_and_skip_directives() -> Result<()> {
    let body = "#name: test\r\nhapp://routing/test\r\n://autorouting/test\r\nhy2://fixture@node.test:443#Node+1%20%F0%9F%8C%8D";
    for format in [Format::Auto, Format::Links] {
        for mut content in std::iter::once(body.to_owned()).chain(
            [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD]
                .iter()
                .map(|codec| {
                    let mut encoded = codec.encode(body);
                    encoded.insert_str(20, "\r\n");
                    encoded
                }),
        ) {
            content.insert(0, '\u{feff}');
            let result = parse_body(content.as_bytes(), format)?;
            assert_eq!(result.nodes.len(), 1);
            assert_eq!(result.nodes[0].name, "Node+1 🌍");
            assert!(result.skipped.is_empty());
        }
    }
    assert!(parse_body(body.as_bytes(), Format::Mihomo).is_err());
    Ok(())
}

#[test]
fn xray_profiles_select_only_the_proxy_and_skip_missing_dialers() -> Result<()> {
    let mut proxy = convert(&json!({"name":"node","type":"hysteria2","server":"example.invalid","port":443,"password":"sample"}))?.outbound;
    proxy["tag"] = json!("proxy");
    let profile = json!({"remarks":"test","outbounds":[{"protocol":"freedom"},{"protocol":"unknown"},proxy],
         "inbounds":[{"listen":"0.0.0.0","port":1}],"routing":{"rules":[]}});
    let mut chain = profile.clone();
    chain["outbounds"][2]["streamSettings"]["sockopt"]["dialerProxy"] = json!("other");
    let body = json!([null,23,{},chain,profile,{"outbounds":[{"protocol":"dns"},proxy]}]);
    let result = parse_body(body.to_string().as_bytes(), Format::Auto)?;
    assert_eq!(result.skipped.len(), 4);
    assert_eq!(result.nodes.len(), 2);
    assert_eq!(result.nodes[0].name, "test");
    let node = &result.nodes[0];
    assert!(node.outbound.get("tag").is_none());
    crate::test_fixtures::xray_accepts(&crate::config::private_config(node, Some(10111), None)?)?;
    assert_eq!(
        parse_body(profile.to_string().as_bytes(), Format::XrayJson)?
            .nodes
            .len(),
        1
    );
    assert!(parse_body(b"{}", Format::XrayJson).is_err());
    assert!(
        parse_body(br#"{"proxies":[]}"#, Format::Auto)?
            .nodes
            .is_empty()
    );
    Ok(())
}

#[test]
fn panel_json_uses_only_the_validated_proxy_and_rejects_unsafe_names() -> Result<()> {
    let mut profile = json!({
        "remarks":"Example", "meta":{"serverDescription":"private-canary"},
        "dns":{"servers":["127.0.0.1"]}, "routing":{"rules":[{"outboundTag":"direct"}]},
        "inbounds":[{"protocol":"http","listen":"0.0.0.0","port":12345}],
        "outbounds":[{"tag":"direct","protocol":"freedom"},
            {"tag":"proxy","protocol":"vless","settings":{"vnext":[{
            "address":"node.test","port":443,"users":[{"id":"d3bd732d-0c6e-4b39-ac70-be96842fc0c0","encryption":"none"}]
            }]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"allowInsecure":false,"serverName":"node.test"}}},
            {"tag":"block","protocol":"blackhole"}]
    });
    let secure = profile.clone();
    profile["outbounds"][1]["streamSettings"]["tlsSettings"]["allowInsecure"] = json!(true);
    let mut private = secure.clone();
    private["remarks"] = json!("https://example.invalid/private-canary");
    let result = parse_body(
        json!([secure, profile, private]).to_string().as_bytes(),
        Format::Auto,
    )?;
    assert_eq!(result.nodes.len(), 1);
    assert!(matches!(
        result.skipped.as_slice(),
        [
            SkippedNode::Warning { index: 1, .. },
            SkippedNode::Entry { index: 2, .. },
            SkippedNode::Entry { index: 3, .. }
        ]
    ));
    assert!(!serde_json::to_string(&result)?.contains("private-canary"));
    let config = crate::config::private_config(&result.nodes[0], Some(10809), None)?;
    assert_eq!(config["outbounds"][0]["protocol"], "vless");
    assert!(!config.to_string().contains("allowInsecure"));
    crate::test_fixtures::xray_accepts(&config)?;
    Ok(())
}

#[test]
fn encoded_panel_links_never_become_nodes_or_expose_credentials() -> Result<()> {
    let notices = "vless://private-canary@0.0.0.0:1#Plan%20expired\nvless://fixture@0.0.0.0:1#https%3A%2F%2Fexample.org%2Fprivate-canary";
    let error = parse_body(STANDARD.encode(notices).as_bytes(), Format::Auto)
        .err()
        .unwrap();
    assert_eq!(
        error.downcast_ref::<PanelNotices>().unwrap().0,
        ["Plan expired"]
    );
    assert!(!error.to_string().contains("private-canary"));
    let mixed = format!("{notices}\nhy2://fixture@host.test:443#Node");
    let mut result = parse_body(mixed.as_bytes(), Format::Links)?;
    assert_eq!(result.take_notices(), ["Plan expired"]);
    assert_eq!(result.nodes.len(), 1);
    assert_eq!(result.nodes[0].name, "Node");
    assert_eq!(result.skipped.len(), 1);
    Ok(())
}

fn hop(tag: &str, port: u16, via: Option<&str>) -> Value {
    let mut out = json!({"protocol":"trojan","tag":tag,"settings":{
        "servers":[{"address":"127.0.0.1","port":port,"password":"fixture"}]
    },"streamSettings":{"network":"tcp","security":"none"}});
    if let Some(via) = via {
        out["streamSettings"]["sockopt"] = json!({"dialerProxy":via});
    }
    out
}

#[test]
fn chains_are_scoped_to_the_selected_profile_and_revalidated_from_cache() -> Result<()> {
    let profile = json!({"remarks":"Route","outbounds":[
        hop("entry",3,None), hop("proxy",1,Some("middle")), hop("middle",2,Some("entry")),
        {"protocol":"freedom","tag":"ignore-this"}
    ]});
    let input = serde_json::to_vec(&profile)?;
    let mut subscription = parse_body(&input, Format::Auto)?;
    assert_eq!(subscription.nodes.len(), 1);
    let node = &subscription.nodes[0];
    let hops = node.validated_hops()?;
    assert_eq!(hops.len(), 3);
    for (index, value) in hops.iter().enumerate() {
        assert_eq!(value["settings"]["servers"][0]["port"], index + 1);
        assert!(value.get("tag").is_none());
        assert!(value["streamSettings"].get("sockopt").is_none());
    }
    assert!(crate::config::private_config(node, Some(10809), None).is_err());
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().to_owned()))?;
    let settings: Settings = serde_json::from_str(r#"{"engine_mode":"per-node"}"#)?;
    let save =
        |data: &Subscription| paths.write("subscription.json", &json!({"source":"","data":data}));
    save(&subscription)?;
    let cached = crate::monitor::cached_subscription(&paths, &settings)?.unwrap();
    assert!(cached.nodes == subscription.nodes);
    subscription.nodes[0].outbound[1]["streamSettings"]["sockopt"] =
        json!({"dialerProxy":"direct"});
    save(&subscription)?;
    assert!(crate::monitor::cached_subscription(&paths, &settings)?.is_none());
    Ok(())
}

#[test]
fn invalid_chains_cannot_inject_dialers_or_weaken_tls() -> Result<()> {
    let root = hop("proxy", 1, Some("entry"));
    let entry = hop("entry", 2, None);
    let mut unsafe_tls = entry.clone();
    unsafe_tls["streamSettings"] = json!({"security":"tls","tlsSettings":{"allowInsecure":true}});
    let mut extra = root.clone();
    extra["streamSettings"]["sockopt"]["mark"] = json!(42);
    let mut other = entry.clone();
    other["proxySettings"] = json!({"tag":"direct"});
    let mut long = vec![root.clone()];
    for i in 1..=MAX_HOPS {
        let tag = if i == 1 {
            "entry".to_owned()
        } else {
            i.to_string()
        };
        long.push(hop(
            &tag,
            2,
            (i < MAX_HOPS).then(|| (i + 1).to_string()).as_deref(),
        ));
    }
    for outbounds in [
        json!([root]),
        json!([root, root, entry]),
        json!([root, entry, entry]),
        json!([root, hop("entry", 2, Some("proxy"))]),
        json!([root, unsafe_tls]),
        json!([root,{"protocol":"freedom","tag":"entry"}]),
        json!([extra, entry]),
        json!([root, other]),
        json!(long),
    ] {
        let data = parse_body(
            &serde_json::to_vec(&json!({"outbounds":outbounds}))?,
            Format::XrayJson,
        )?;
        assert!(data.nodes.is_empty());
        assert_eq!(data.skipped.len(), 1);
        assert!(!serde_json::to_string(&data)?.contains("fixture"));
    }
    Ok(())
}

#[test]
fn proxy_links_support_optional_auth_typed_endpoints_and_encoded_lists() -> Result<()> {
    let links = [
        "socks5://proxy.invalid:1080",
        "http://[2001:db8::2]:8080/",
        "SOCKS5://a%40b:s%3A%40%2F%25%23+@proxy.invalid:1080#Test%20A",
        "http://a%40b:s%3A%40%2F%25%23+@[2001:db8::2]:8080#Test%20B",
    ];
    let settings = Settings {
        manual_links: links.iter().map(|l| l.to_string()).collect(),
        ..Default::default()
    };
    let manual = manual_nodes(&settings)?;
    let body = links.join("\n");
    for contents in [&body, &STANDARD.encode(&body)] {
        for format in [Format::Auto, Format::Links] {
            let result = parse_body(contents.as_bytes(), format)?;
            assert!(result.nodes == manual);
            assert_eq!(result.skipped.len(), 4);
            assert!(result.skipped.iter().all(|item|matches!(item,SkippedNode::Warning{warning,..} if warning.en.contains("SOCKS5") && warning.ru.contains("HTTP"))));
        }
    }
    assert!(manual[0].name.starts_with("SOCKS5-") && !manual[0].name.contains("proxy.invalid"));
    assert!(manual[1].name.starts_with("HTTP-") && !manual[1].name.contains("2001:"));
    assert_eq!(
        manual[0].name,
        link_node("socks5://other:auth@proxy.invalid:1080")?.name
    );
    assert_eq!(manual[2].name, "Test A");
    assert_eq!(manual[3].name, "Test B");
    for (i, node) in manual.iter().enumerate() {
        assert_eq!(
            node.outbound["protocol"],
            if i % 2 == 0 { "socks" } else { "http" }
        );
        let server = &node.outbound["settings"]["servers"][0];
        if i < 2 {
            assert!(server.get("users").is_none());
        } else {
            assert_eq!(server["users"], json!([{"user":"a@b","pass":"s:@/%#+"}]));
        }
        crate::test_fixtures::xray_accepts(&crate::config::private_config(
            node,
            Some(18080),
            None,
        )?)?;
    }
    Ok(())
}

#[test]
fn proxy_links_reject_ambiguous_urls_downgrades_and_partial_auth_without_disclosure() -> Result<()>
{
    for bad in [
        "http://proxy.invalid",
        "http://proxy.invalid:80/subscription",
        "http://proxy.invalid:80?token=canary",
        "http://canary@proxy.invalid:80",
        "http://canary:@proxy.invalid:80",
        "http://:canary@proxy.invalid:80",
        "http://a%3Ab:canary@proxy.invalid:8080",
        "http://a:canary%0d%0a@proxy.invalid:80",
        "http://a:canary@b@proxy.invalid:80",
        "socks5://proxy.invalid:0",
        "socks5://proxy.invalid:+80",
        "socks5://proxy.invalid:65536",
        "socks5://[::1]:1080?security=tls",
        "socks5://a:%zz@proxy.invalid:80",
        "socks5://a:canary@proxy.invalid:1080#%0a",
        "socks5://a:canary@proxy.invalid:1080#http%3A%2F%2Fcanary",
        &format!("socks5://{}:canary@proxy.invalid:1080", "é".repeat(128)),
        &format!("socks5://user:{}@proxy.invalid:1080", "a".repeat(256)),
    ] {
        let result = parse_body(bad.as_bytes(), Format::Links)?;
        assert!(result.nodes.is_empty());
        let reason = serde_json::to_string(&result.skipped)?;
        assert!(!reason.contains("canary") && !reason.contains("proxy.invalid"));
        assert!(
            manual_nodes(&Settings {
                manual_links: vec![bad.into()],
                ..Default::default()
            })
            .is_err()
        );
    }
    for kind in ["socks5", "http"] {
        let base = json!({"name":"Test","type":kind,"server":"proxy.invalid","port":1234,"username":"name","password":"canary"});
        let node = convert(&base)?;
        for key in [
            "tls",
            "headers",
            "dialer-proxy",
            "network",
            "unknown-canary",
        ] {
            let mut changed = base.clone();
            changed[key] = json!(true);
            assert!(convert(&changed).is_err());
        }
        let mut changed = node.clone();
        changed.outbound["streamSettings"] = json!({"security":"tls"});
        assert!(changed.validated_hops().is_err());
        changed = node.clone();
        changed.outbound["settings"]["servers"][0]["users"][0]["pass"] = json!("");
        assert!(changed.validated_hops().is_err());
    }
    Ok(())
}
