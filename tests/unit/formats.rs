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
fn xray_profiles_select_only_the_proxy_and_skip_chains() -> Result<()> {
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
