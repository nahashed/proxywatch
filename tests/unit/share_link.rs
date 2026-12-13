use super::*;

const ID: &str = "d3bd732d-0c6e-4b39-ac70-be96842fc0c0";

#[test]
fn vless_handles_reality_and_decodes_remarks_once() -> NodeResult<()> {
    let link = format!(
        "vless://{ID}@[2001:db8::2]:443?security=reality&pbk={}&sid=0002&spx=%2Fpath&pqv=example&flow=xtls-rprx-vision&type=raw&encryption=custom%2Btest#%D0%95%D0%A1+1%3F%20%F0%9F%8C%8D?serverDescription=hidden",
        "A".repeat(43)
    );
    let proxy = parse(&link)?;
    assert_eq!(proxy["server"], "2001:db8::2");
    assert_eq!(proxy["name"], "ЕС+1? 🌍");
    assert_eq!(proxy["network"], "tcp");
    assert_eq!(proxy["client-fingerprint"], "chrome");
    assert_eq!(proxy["encryption"], "custom+test");
    assert_eq!(proxy["reality-opts"]["short-id"], "0002");
    assert_eq!(proxy["reality-opts"]["spider-x"], "/path");
    assert_eq!(proxy["reality-opts"]["mldsa65-verify"], "example");
    Ok(())
}

#[test]
fn trojan_preserves_auth_and_transport_fields() -> NodeResult<()> {
    let proxy = parse(
        "trojan://p%40ss%3A%25+word@example.test:443?type=ws&path=%2Fws%3Fed%3D2048&host=ws.test&alpn=h2%2Chttp%2F1.1&fp=firefox",
    )?;
    assert_eq!(proxy["tls"], true);
    assert_eq!(proxy["sni"], "example.test");
    assert_eq!(proxy["password"], "p@ss:%+word");
    assert_eq!(
        proxy["ws-opts"],
        json!({"path":"/ws?ed=2048","headers":{"Host":"ws.test"}})
    );
    assert_eq!(proxy["alpn"], json!(["h2", "http/1.1"]));
    let grpc = parse(
        "trojan://abc@example.test:8443?type=grpc&serviceName=svc&mode=multi&authority=grpc.test&peer=tls.test",
    )?;
    assert_eq!(grpc["sni"], "tls.test");
    assert_eq!(
        grpc["grpc-opts"],
        json!({"grpc-service-name":"svc","mode":"multi","authority":"grpc.test"})
    );
    let xhttp = parse(
        "trojan://abc@example.test:443?type=splithttp&extra=%7B%22xPaddingBytes%22%3A%22100-200%22%7D",
    )?;
    assert_eq!(xhttp["network"], "xhttp");
    assert_eq!(xhttp["xhttp-opts"]["extra"]["xPaddingBytes"], "100-200");
    Ok(())
}

#[test]
fn shadowsocks_supports_sip002_and_legacy_password_delimiters() -> NodeResult<()> {
    let user = "aes-256-gcm:s:e@cr+et";
    for codec in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        for link in [
            format!("ss://{}@host.test:8388/#node", codec.encode(user)),
            format!(
                "ss://{}#node",
                codec.encode(format!("{user}@host.test:8388"))
            ),
            "ss://aes-256-gcm:s%3Ae%40cr%2Bet@host.test:8388#node".into(),
        ] {
            let proxy = parse(&link)?;
            assert_eq!(
                proxy,
                json!({"type":"ss","name":"node","cipher":"aes-256-gcm","password":"s:e@cr+et","server":"host.test","port":8388})
            );
        }
    }
    Ok(())
}

#[test]
fn hysteria_supports_anonymous_auth_and_hopping() -> NodeResult<()> {
    let hy = parse("hy2://host.test/?sni=peer.test")?;
    assert_eq!(hy["port"], 443);
    assert_eq!(hy["password"], "");
    let proxy = parse(
        "hysteria2://token@[::1]:443,8443-8445/?obfs=salamander&obfs-password=fixture&hop-interval=30#node",
    )?;
    assert_eq!(proxy["type"], "hysteria2");
    assert_eq!(proxy["server"], "::1");
    assert_eq!(proxy["port"], 443);
    assert_eq!(proxy["ports"], "443,8443-8445");
    assert_eq!(proxy["obfs-password"], "fixture");
    Ok(())
}

#[test]
fn vmess_accepts_aead_uri_and_legacy_json_with_numeric_or_string_port() -> NodeResult<()> {
    let uri = parse(&format!(
        "vmess://{ID}@host.test:443?security=tls&encryption=auto&type=ws&host=ws.test&path=%2Fr#node"
    ))?;
    for (aid, port) in [(json!("0"), json!(443)), (json!(0), json!("443"))] {
        let profile = json!({"v":"2","ps":"node","add":"host.test","port":port,"id":ID,"aid":aid,"scy":"auto","net":"ws","type":"none","host":"ws.test","path":"/r","tls":"tls"});
        let legacy = parse(&format!(
            "vmess://{}",
            STANDARD_NO_PAD.encode(profile.to_string())
        ))?;
        assert_eq!(legacy, uri);
    }
    Ok(())
}

#[test]
fn malformed_and_insecure_uris_are_rejected_without_exposing_secrets() {
    for line in [
        "ss://aes-256-gcm:canary@host.test:123?plugin=unsupported",
        "ss://canary@host.test:123",
        "hy2://canary@[::1]:65536",
        "hy2://canary@host.test:8445-8443",
        "hy2://canary@host.test:0",
        "trojan://canary@host.test:443?allowInsecure=1",
        "trojan://canary@host.test:443?insecure=true&insecure=false",
        "trojan://canary@host.test:443?type=quic",
        "trojan://canary@host.test:443?type=xhttp&extra=%7B",
        "vless://canary@host.test:443?type=h2",
        "vless://canary@host.test:443?fm=invalid",
        "vmess://canary@host.test:443?aid=2",
        "trojan://canary@host.test:443#%XX",
        "trojan://canary@host.test:443#%0A",
        "trojan://canary@host.test:443#%ff",
        "tuic://canary@host.test:443",
    ] {
        let error = parse(line).unwrap_err();
        assert!(!error.en.contains("canary") && !error.ru.contains("canary"));
    }
}

#[test]
fn decoding_supports_url_safe_and_standard_base64_and_rejects_non_text() {
    let message = "https://example.test/???🤖+";
    for codec in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        let encoded = codec.encode(message);
        assert_eq!(decode_base64(&encoded).as_deref(), Some(message));
    }
    assert!(decode_base64(&STANDARD.encode([0xff, 0xfe])).is_none());
}

#[test]
fn ss_2022_and_legacy_vmess_do_not_silently_drop_key_material() -> NodeResult<()> {
    let ss = parse("ss://2022-blake3-aes-128-gcm%3AAQEBAQEBAQEBAQEBAQEBAQ%3D%3D@host.test:8388")?;
    assert_eq!(ss["cipher"], "2022-blake3-aes-128-gcm");
    assert_eq!(ss["password"], "AQEBAQEBAQEBAQEBAQEBAQ==");
    for aid in [json!("1"), json!(1)] {
        let profile = json!({"id":ID,"add":"host.test","port":"443","aid":aid});
        let link = format!("vmess://{}", STANDARD.encode(profile.to_string()));
        assert!(parse(&link).is_err());
    }
    Ok(())
}
#[test]
fn converted_share_links_produce_accepted_xray_outbounds() -> anyhow::Result<()> {
    let legacy = STANDARD.encode(
        json!({
            "ps":"legacy", "id":ID, "aid":0, "port":"443", "add":"proxy.example",
            "net":"ws", "path":"/test", "tls":"tls", "scy":"auto"
        })
        .to_string(),
    );
    let corpus = [
        (
            format!("vless://{ID}@proxy.example:443?security=tls&type=ws&path=%2Fws%3Fed%3D2048"),
            "vless",
            "ws",
        ),
        (
            "trojan://fixture@proxy.example:443?type=grpc&mode=multi&serviceName=rpc".into(),
            "trojan",
            "grpc",
        ),
        (
            "trojan://fixture@proxy.example:443?type=httpupgrade&path=%2Ftcp".into(),
            "trojan",
            "httpupgrade",
        ),
        (
            "ss://aes-256-gcm:fixture@proxy.example:8388".into(),
            "shadowsocks",
            "raw",
        ),
        (
            "hy2://fixture@proxy.example:443,8443-8445?obfs=salamander&obfs-password=fixture"
                .into(),
            "hysteria",
            "hysteria",
        ),
        (
            format!("vmess://{ID}@proxy.example:443?security=tls&type=ws"),
            "vmess",
            "ws",
        ),
        (format!("vmess://{legacy}"), "vmess", "ws"),
    ];
    for (link, protocol, transport) in corpus {
        let input = json!({"proxies":[parse(&link)?]});
        let subscription = crate::subscription::parse(&serde_json::to_vec(&input)?)?;
        let node = subscription
            .nodes
            .first()
            .unwrap_or_else(|| panic!("Missing {protocol}/{transport}"));
        assert_eq!(node.outbound["protocol"], protocol);
        if protocol != "shadowsocks" {
            assert_eq!(node.outbound["streamSettings"]["network"], transport);
        }
        let mut config = crate::config::private_config(node, Some(18081), Some(18082))?;
        if let Ok(binary) = std::env::var("PROXYWATCH_TEST_XRAY") {
            crate::profile::adapt_udp_hop(&mut config, &binary);
        }
        crate::test_fixtures::xray_accepts(&config)?;
    }
    Ok(())
}
