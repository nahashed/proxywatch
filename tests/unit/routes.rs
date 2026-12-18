use super::*;
use crate::{
    routing::{self, DefaultRoute, Routing, Service, ServiceListen},
    storage::ServiceState,
};

#[test]
fn route_list_follows_xray_order_and_uses_only_live_exits() -> Result<()> {
    let settings = Settings {
        routing: Routing {
            block: vec!["port:22".into()],
            proxy: vec!["domain:example.org".into()],
            direct: vec!["192.0.2.0/24".into()],
            default: DefaultRoute::Direct,
        },
        services: vec![
            Service {
                name: "Check".into(),
                interval_seconds: 60,
                check_url: "https://check.example.org".into(),
                ..Default::default()
            },
            Service {
                name: "Calendar".into(),
                listen: Some(ServiceListen {
                    http_port: Some(17809),
                    socks_port: None,
                }),
                interval_seconds: 60,
                own_route: true,
                allow_direct: true,
                check_url: "https://calendar.example.org".into(),
                domains: vec!["full:calendar.example.org".into()],
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let mut state = State {
        status: "healthy".into(),
        active: Some("Exit".into()),
        ..Default::default()
    };
    state.services.insert(
        "Calendar".into(),
        ServiceState {
            direct: true,
            ..Default::default()
        },
    );
    let files = Files::default();
    let list = routes(&settings, &state, true, &files, false);
    let mut rules = Vec::new();
    routing::configure(&settings, &["http".into()], &mut rules, &mut Vec::new())?;
    assert_eq!(
        list.iter().map(|r| r.kind).collect::<Vec<_>>(),
        ["block", "service", "proxy", "direct", "default"]
    );
    assert_eq!(list[0].destination, rules[0]["outboundTag"]);
    assert_eq!(
        list[0].entries[0].rule,
        format!("port:{}", rules[0]["port"].as_str().unwrap())
    );
    assert_eq!(list[1].listen.unwrap().http_port, Some(17809));
    assert_eq!(rules[1]["inboundTag"][0], "service-in-17809");
    assert_eq!(list[1].entries[0].rule, rules[2]["domain"][0]);
    assert_eq!(list[1].destination, "direct");
    assert_eq!(list[2].entries[0].rule, rules[3]["domain"][0]);
    assert_eq!(list[2].node, Some("Exit"));
    assert_eq!(list[3].entries[0].rule, rules[4]["ip"][0]);
    assert_eq!(list[4].destination, rules[5]["outboundTag"]);
    assert!(
        routes(&settings, &state, false, &files, false)
            .iter()
            .all(|r| r.destination == "stopped" && r.node.is_none())
    );
    state.active = None;
    assert!(
        routes(&settings, &state, true, &files, false)[1..]
            .iter()
            .all(|r| r.destination == "unavailable" && r.node.is_none())
    );
    state.main_direct = true;
    assert_eq!(
        routes(&settings, &state, true, &files, false)[2].destination,
        "direct"
    );
    Ok(())
}

#[test]
fn domain_search_includes_collapsed_categories_and_stops_at_page_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(
        dir.path().join("geosite.dat"),
        b"\x0a\x16\x0a\x02ZZ\x12\x07\x08\x02\x12\x03abc\x12\x07\x08\x03\x12\x03xyz",
    )?;
    let mut settings = Settings::default();
    settings.routing.proxy = vec!["geosite:zz".into(), "domain:xyz.org".into()];
    let state = State::default();
    let files = Files::open(dir.path().to_str(), &settings);
    let list = routes(&settings, &state, false, &files, true);
    let mut found = Vec::new();
    lines(Language::En, &list, false, " XYZ ", |row| {
        found.push(row.to_owned());
        Ok(false)
    })?;
    assert_eq!(found.len(), 1);
    assert!(found[0].contains("geosite:zz · full:xyz"));
    Ok(())
}
