use super::*;

#[test]
fn reality_key_requires_canonical_unpadded_base64url_for_32_bytes() {
    let key = URL_SAFE_NO_PAD.encode([0xff; 32]);
    assert!(valid_reality_key(&key));
    assert!(!valid_reality_key(&key.replace('_', "/")));
    assert!(!valid_reality_key(&format!("{key}=")));
    assert!(!valid_reality_key(&key.replace('8', "9")));
    assert!(!valid_reality_key(&URL_SAFE_NO_PAD.encode([0; 31])));
    assert!(!valid_reality_key(&URL_SAFE_NO_PAD.encode([0; 33])));
}

#[test]
fn reality_fingerprint_matches_the_supported_xray_registry() {
    for name in [
        "",
        "cHroMe",
        "randomized",
        "HelloFirefox_148",
        "helloios_11_1",
    ] {
        assert!(validate_fingerprint(name).is_ok(), "{name}");
    }
    for name in ["unsafe", "HelloGolang", "unknown", " chrome"] {
        assert!(validate_fingerprint(name).is_err(), "{name}");
    }
}

fn check_outbound(outbound: &Value) -> anyhow::Result<()> {
    let node = crate::subscription::Node {
        name: "fixture".into(),
        outbound: outbound.clone(),
    };
    let mut config = crate::config::private_config(&node, Some(18080), None)?;
    if let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") {
        adapt_udp_hop(&mut config, &binary);
    }
    crate::test_fixtures::xray_accepts(&config)
}

#[test]
fn vless_encryption_protects_public_xhttp_without_tls() -> anyhow::Result<()> {
    // Public authentication key generated with xray vlessenc.
    let encryption = "mlkem768x25519plus.native.0rtt.-Di2QWk0Q8CvCMqrxadEBx5Ql09t1mV9kBMA6EeUtTE";
    let mut outbound = json!({
        "protocol": "vless",
        "settings": {"vnext": [{
            "address": "example.org", "port": 443,
            "users": [{"id": "d3bd732d-0c6e-4b39-ac70-be96842fc0c0", "encryption": encryption}]
        }]}
    });
    check_outbound(&outbound)?;
    outbound["streamSettings"] = json!({"network":"xhttp","security":"none"});
    check_outbound(&outbound)?;
    for disabled in ["none", "NONE", " none ", " ", ""] {
        outbound["settings"]["vnext"][0]["users"][0]["encryption"] = json!(disabled);
        assert!(validate_outbound(&outbound).is_err());
    }
    outbound["settings"]["vnext"][0]["users"][0]["encryption"] = json!(encryption);
    outbound["streamSettings"] = json!({"security":"tls","tlsSettings":{"allowInsecure":true}});
    assert!(validate_outbound(&outbound).is_err());
    Ok(())
}

#[test]
fn validates_each_transport_before_handing_it_to_xray() -> anyhow::Result<()> {
    let mut outbound = json!({"protocol":"vless","settings":{"vnext":[{"address":"example.org","port":443,"users":[{"id":"d3bd732d-0c6e-4b39-ac70-be96842fc0c0","encryption":"none"}]}]}});
    for (network, key, options) in [
        (
            "raw",
            "tcpSettings",
            json!({"header":{"type":"http","request":{"path":["/"],"headers":{"Host":["example.org"]}}}}),
        ),
        (
            "ws",
            "wsSettings",
            json!({"path":"/ws?ed=2048","host":"example.org"}),
        ),
        (
            "httpupgrade",
            "httpupgradeSettings",
            json!({"path":"/","host":"example.org"}),
        ),
        (
            "grpc",
            "grpcSettings",
            json!({"serviceName":"chat","multiMode":true}),
        ),
        (
            "xhttp",
            "xhttpSettings",
            json!({"path":"/","mode":"auto","extra":{"xPaddingBytes":"100-200","xmux":{"maxConcurrency":"1-3"}}}),
        ),
    ] {
        outbound["streamSettings"] = json!({"network":network,key:options,"security":"tls","tlsSettings":{"serverName":"example.org","fingerprint":"chrome","verifyPeerCertByName":"example.org","pinnedPeerCertSha256":"00".repeat(32)}});
        check_outbound(&outbound)?;
        outbound["streamSettings"][key]["sockopt"] = json!({"dialerProxy":"direct"});
        assert!(validate_outbound(&outbound).is_err(), "{network}");
        outbound["streamSettings"][key] = options;
        outbound["streamSettings"]["tlsSettings"]["allowInsecure"] = json!(true);
        assert!(validate_outbound(&outbound).is_err(), "{network}");
    }
    for network in ["h2", "http", "quic"] {
        outbound["streamSettings"] = json!({"network":network,"security":"tls"});
        assert!(validate_outbound(&outbound).is_err());
    }
    outbound["streamSettings"] = json!({"network":"xhttp","security":"tls","xhttpSettings":{"extra":{"downloadSettings":{"network":"xhttp","security":"tls","tlsSettings":{"masterKeyLog":"/tmp/secret"}}}}});
    assert!(validate_outbound(&outbound).is_err());
    outbound["streamSettings"] = json!({"network":"raw","security":"none"});
    assert!(validate_outbound(&outbound).is_err());
    outbound["settings"]["vnext"][0]["address"] = json!("127.0.0.1");
    check_outbound(&outbound)?;
    Ok(())
}

#[test]
fn validates_server_passwords_and_aead_keys() -> anyhow::Result<()> {
    for method in [
        "aes-128-gcm",
        "chacha20-ietf-poly1305",
        "2022-blake3-aes-256-gcm",
    ] {
        let password = if method.starts_with("2022") {
            STANDARD.encode([1; 32])
        } else {
            "example".into()
        };
        let mut outbound = json!({"protocol":"shadowsocks","settings":{"servers":[{"address":"example.org","port":443,"method":method,"password":password}]}});
        check_outbound(&outbound)?;
        outbound["settings"]["servers"][0]["password"] = json!("");
        assert!(validate_outbound(&outbound).is_err());
    }
    let mut trojan = json!({"protocol":"trojan","settings":{"servers":[{"address":"example.org","port":443,"password":"fixture"}]},"streamSettings":{"network":"raw","security":"tls"}});
    check_outbound(&trojan)?;
    trojan["streamSettings"]["security"] = json!("none");
    assert!(validate_outbound(&trojan).is_err());
    Ok(())
}

#[test]
fn cached_v018_outbounds_remain_usable_without_rewriting_secrets() -> anyhow::Result<()> {
    let cached = json!({"skipped":[], "nodes":[
        {"name":"legacy-reality","outbound":{
            "protocol":"vless",
            "settings":{"vnext":[{"address":"node.test","port":443,"users":[{"id":"d3bd732d-0c6e-4b39-ac70-be96842fc0c0","flow":"xtls-rprx-vision","encryption":"none"}]}]},
            "streamSettings":{"network":"raw","security":"reality","realitySettings":{"serverName":"node.test","publicKey":URL_SAFE_NO_PAD.encode([7;32]),"shortId":"0123","fingerprint":"chrome"}}
        }},
        {"name":"legacy-hy2","outbound":{
            "protocol":"hysteria","settings":{"address":"node.test","port":443,"version":2},
            "streamSettings":{"network":"hysteria","security":"tls",
                "tlsSettings":{"serverName":"node.test","alpn":["h3"],"pinnedPeerCertSha256":"ac".repeat(32)},
                "hysteriaSettings":{"version":2,"auth":"fixture"},
                "finalmask":{"udp":[{"type":"salamander","settings":{"password":"sample"}}],
                    "quicParams":{"brutalUp":"10 Mbps","brutalDown":"20 Mbps","congestion":"brutal","bbrProfile":"standard"}}
            }
        }}
    ]});
    let subscription: crate::subscription::Subscription = serde_json::from_value(cached.clone())?;
    for node in &subscription.nodes {
        check_outbound(&node.outbound)?;
    }
    assert_eq!(serde_json::to_value(subscription)?, cached);
    Ok(())
}

#[test]
fn raw_profiles_cannot_read_files_redirect_traffic_or_expose_untrusted_values() {
    let reject = |outbound: Value| {
        let error = validate_outbound(&outbound).unwrap_err();
        assert!(!error.en.contains("private-canary") && !error.ru.contains("private-canary"));
    };
    let outbound = json!({"protocol":"trojan","settings":{"servers":[{"address":"node.test","port":443,"password":"private-canary"}]},"streamSettings":{"network":"raw","security":"tls"}});
    for tls in [
        json!({"allowInsecure":true}),
        json!({"allowInsecureIfPinned":true}),
        json!({"masterKeyLog":"/private-canary"}),
        json!({"certificates":[{"certificateFile":"/private-canary","keyFile":"/private-canary"}]}),
        json!({"echConfigList":"https://private-canary.test/"}),
        json!({"echSockopt":{"dialerProxy":"private-canary"}}),
        json!({"serverName":"fromMitm"}),
        json!({"verifyPeerCertByName":"fromMitm"}),
        json!({"alpn":["fromMitm"]}),
        json!({"private-canary":true}),
    ] {
        let mut candidate = outbound.clone();
        candidate["streamSettings"]["tlsSettings"] = tls;
        reject(candidate);
    }
    for (network, key, options) in [
        (
            "raw",
            "tcpSettings",
            json!({"header":{"type":"http","request":{"path":["/\r\nprivate-canary"]}}}),
        ),
        (
            "ws",
            "wsSettings",
            json!({"headers":{"host":"bad\r\nX-Hidden: private-canary"}}),
        ),
        (
            "httpupgrade",
            "httpupgradeSettings",
            json!({"heartbeatPeriod":{"dialerProxy":"private-canary"}}),
        ),
        (
            "grpc",
            "grpcSettings",
            json!({"authority":"bad\nprivate-canary"}),
        ),
        (
            "xhttp",
            "xhttpSettings",
            json!({"extra":{"xmux":{"maxConcurrency":{"private-canary":true}}}}),
        ),
        (
            "xhttp",
            "xhttpSettings",
            json!({"extra":{"downloadSettings":{"network":"xhttp","security":"tls","sockopt":{"dialerProxy":"private-canary"}}}}),
        ),
        (
            "xhttp",
            "xhttpSettings",
            json!({"extra":{"downloadSettings":{"network":"xhttp","security":"tls","tlsSettings":{"allowInsecure":true}}}}),
        ),
    ] {
        let mut candidate = outbound.clone();
        candidate["streamSettings"] = json!({"network":network,"security":"tls",key:options});
        reject(candidate);
    }
    for malformed in [
        Value::Null,
        json!(false),
        json!(0),
        json!([]),
        json!("private-canary\n"),
        json!({}),
    ] {
        reject(malformed.clone());
        for pointer in [
            "/settings",
            "/settings/servers",
            "/settings/servers/0",
            "/settings/servers/0/password",
            "/streamSettings",
        ] {
            let mut candidate = outbound.clone();
            *candidate.pointer_mut(pointer).unwrap() = malformed.clone();
            reject(candidate);
        }
    }
}

#[test]
fn fingerprint_warnings_cover_nested_streams_and_deduplicate_per_node() {
    let tls = json!({"security":"tls","tlsSettings":{"fingerprint":""}});
    let reality = json!({"security":"reality","realitySettings":{"fingerprint":"RaNdOmIzEd"}});
    let chain = json!([
        {"streamSettings":tls},
        {"streamSettings":reality},
        {"streamSettings":{"security":"tls","network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":reality}}}}
    ]);
    assert_eq!(warnings(&chain).len(), 2);
    for stream in [
        json!({"security":"tls"}),
        tls.clone(),
        reality.clone(),
        json!({"network":"xhttp","xhttpSettings":{"downloadSettings":tls}}),
        json!({"network":"xhttp","xhttpSettings":{"extra":{"downloadSettings":reality}}}),
    ] {
        assert_eq!(warnings(&json!({"streamSettings":stream})).len(), 1);
    }
    for stream in [
        json!({"network":"hysteria","security":"tls"}),
        json!({"security":"tls","tlsSettings":{"fingerprint":"chrome"}}),
        json!({"security":"reality"}),
        json!({"security":"none"}),
    ] {
        assert!(warnings(&json!({"streamSettings":stream})).is_empty());
    }
}
