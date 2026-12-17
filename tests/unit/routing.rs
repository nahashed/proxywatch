use super::*;

fn example() -> Service {
    Service {
        name: "Calendar".into(),
        check_url: "https://calendar.example.org/".into(),
        domains: vec!["domain:example.org".into()],
        interval_seconds: 60,
        own_route: true,
        fixed_node: None,
        node_filter: Default::default(),
        allow_direct: false,
        allow_direct_bypass: false,
        volume_check: None,
        listen: None,
    }
}

#[test]
fn defaults_never_add_direct_access() -> Result<()> {
    let settings = Settings::default();
    let mut rules = Vec::new();
    let mut outbounds = Vec::new();
    let balancers = configure(&settings, &["http".into()], &mut rules, &mut outbounds)?;
    assert_eq!(balancers.len(), 1);
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0]["balancerTag"], "main");
    assert!(outbounds.is_empty());
    assert_eq!(serde_json::from_str::<Routing>("{}")?, Routing::default());
    assert!(serde_json::from_str::<Routing>(r#"{"default":"allow"}"#).is_err());
    assert!(serde_json::from_str::<Routing>(r#"{"proxxy":[]}"#).is_err());
    let service: Service = serde_json::from_value(
        json!({"name":"Site","check_url":"https://example.org","interval_seconds":15}),
    )?;
    assert!(!service.allow_direct && !service.own_route);
    Ok(())
}

#[test]
fn first_matching_rule_wins_and_probes_are_out_of_scope() -> Result<()> {
    let settings = Settings {
        routing: Routing {
            block: vec![
                "full:blocked.example.org".into(),
                "port:10-12,443".into(),
                "2001:db8::/32".into(),
            ],
            proxy: vec!["keyword:example".into()],
            direct: vec!["regexp:^test[0-9]+$".into(), "127.0.0.1".into()],
            ..Default::default()
        },
        services: vec![
            Service {
                name: "Passive".into(),
                own_route: false,
                ..example()
            },
            example(),
        ],
        ..Default::default()
    };
    let mut rules = Vec::new();
    let mut outbounds = Vec::new();
    let balancers = configure(
        &settings,
        &["http".into(), "mixed".into()],
        &mut rules,
        &mut outbounds,
    )?;
    assert_eq!(balancers[1]["tag"], "svc-1");
    assert_eq!(balancers[1]["selector"], json!(["block"]));
    assert_eq!(rules.len(), 8);
    assert!(
        rules
            .iter()
            .all(|r| r["inboundTag"] == json!(["http", "mixed"]))
    );
    assert!(rules[..3].iter().all(|r| r["outboundTag"] == "block"));
    assert_eq!(rules[3]["balancerTag"], "svc-1");
    assert_eq!(rules[4]["balancerTag"], "main");
    assert!(rules[5..7].iter().all(|r| r["outboundTag"] == "direct"));
    assert_eq!(rules[7]["balancerTag"], "main");
    assert_eq!(
        outbounds[0]["settings"]["finalRules"][0]["ip"],
        json!(["127.0.0.1"])
    );
    Ok(())
}

#[test]
fn malformed_and_unsupported_rules_are_rejected() {
    for item in [
        "",
        "example.org",
        "domain:",
        "full:example..org",
        "domain:https://example.org",
        "keyword:abc\n",
        "regexp:(",
        "regexp:[abc",
        "geoip:",
        "geoip:../file",
        "port:0",
        "port:65536",
        "port:443-80",
        "port:8080,",
        "10.0.0.1/33",
        "::1/129",
        "ip:10.0.0.1",
        "ext:local.dat:test",
    ] {
        let mut settings = Settings::default();
        settings.routing.direct.push(item.into());
        assert!(validate(&settings).is_err(), "{item}");
    }
}

#[test]
fn only_used_geo_files_are_required() -> Result<()> {
    let root = tempfile::tempdir()?;
    let mut settings = Settings::default();
    settings.routing.block.push("geoip:zz".into());
    assert!(validate(&settings).is_err());
    settings.geo_dir = Some(root.path().to_string_lossy().into_owned());
    assert!(validate(&settings).is_err());
    std::fs::write(root.path().join("geoip.dat"), [1])?;
    validate(&settings)?;
    settings.services.push(Service {
        domains: vec!["geosite:zz".into()],
        ..example()
    });
    assert!(validate(&settings).is_err());
    std::fs::write(root.path().join("geosite.dat"), [1])?;
    validate(&settings)
}

#[test]
fn conflicting_pins_can_be_loaded_for_repair_but_not_saved() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let paths = crate::storage::Paths::resolve(Some(dir.path().into()))?;
    let mut settings = Settings {
        subscription_url: "https://example.org/list".into(),
        services: vec![Service {
            fixed_node: Some("B".into()),
            ..example()
        }],
        ..Default::default()
    };
    paths.save_settings(&settings)?;
    settings.fixed_node = Some("A".into());
    assert_eq!(
        paths.save_settings(&settings).unwrap_err().to_string(),
        message!(conflicting_pins)
    );
    assert!(paths.load_settings()?.fixed_node.is_none());

    let file = dir.path().join("settings.json");
    std::fs::write(file, serde_json::to_vec(&settings)?)?;
    assert!(paths.load_settings()? == settings);
    settings.fixed_node = Some("B".into());
    paths.save_settings(&settings)?;
    settings.services[0].fixed_node = None;
    paths.save_settings(&settings)
}

#[test]
fn services_require_unique_safe_names_and_valid_routes() {
    let mut settings = Settings {
        services: vec![example()],
        ..Default::default()
    };
    assert!(validate(&settings).is_ok());
    for service in [
        Service {
            name: "calendar".into(),
            ..example()
        },
        Service {
            name: "https://example.org".into(),
            ..example()
        },
        Service {
            name: "Notes\n".into(),
            ..example()
        },
    ] {
        settings.services = vec![example(), service];
        assert!(validate(&settings).is_err());
    }
    for service in [
        Service {
            check_url: "https://nahashed:secret@example.org".into(),
            ..example()
        },
        Service {
            interval_seconds: 0,
            ..example()
        },
        Service {
            domains: Vec::new(),
            ..example()
        },
        Service {
            domains: vec!["192.0.2.0/33".into()],
            ..example()
        },
        Service {
            domains: vec!["port:80".into()],
            ..example()
        },
        Service {
            own_route: false,
            allow_direct: true,
            ..example()
        },
    ] {
        settings.services = vec![service];
        assert!(validate(&settings).is_err());
    }
    settings.services = (0..17)
        .map(|index| Service {
            name: format!("Service {index}"),
            own_route: false,
            ..example()
        })
        .collect();
    assert!(validate(&settings).is_err());
    settings.services.pop();
    assert!(validate(&settings).is_ok());
    settings.services[0].own_route = true;
    assert!(validate(&settings).is_ok());
}

#[test]
fn fragment_exit_is_opt_in_and_obeys_direct_limits() -> Result<()> {
    let mut settings = Settings::default();
    settings.routing.direct.push("192.168.1.5/32".into());
    settings.direct_bypass = Some(serde_json::from_value(json!({"mode":"fragment"}))?);
    let mut rules = vec![];
    let mut out = vec![];
    configure(&settings, &["http".into()], &mut rules, &mut out)?;
    let exit = out.iter().find(|v| v["tag"] == "direct-dpi").unwrap();
    let direct = out.iter().find(|v| v["tag"] == "direct").unwrap();
    assert_eq!(
        exit["settings"]["finalRules"],
        direct["settings"]["finalRules"]
    );
    assert_eq!(exit["settings"]["fragment"]["packets"], "tlshello");
    assert!(rules.iter().all(|rule| rule["outboundTag"] != "direct-dpi"));
    for bad in [
        json!({"length":"0"}),
        json!({"interval":"20-10"}),
        json!({"packets":"all"}),
        json!({"interval":"65536"}),
    ] {
        settings.direct_bypass = Some(serde_json::from_value(
            json!({"mode":"fragment","fragment":bad}),
        )?);
        assert!(validate(&settings).is_err());
    }
    Ok(())
}

#[test]
fn local_socks_filters_resolved_addresses_before_forwarding() -> Result<()> {
    let mut settings = Settings::default();
    for endpoint in [
        "127.0.0.1:0",
        "127.0.0.1:10808",
        "10.2.3.4:1080",
        "[::]:1111",
    ] {
        settings.socks_port = Some(10808);
        settings.direct_bypass = Some(serde_json::from_value(
            json!({"mode":"socks","socks":endpoint}),
        )?);
        assert!(validate(&settings).is_err());
    }
    settings.direct_bypass = Some(serde_json::from_value(
        json!({"mode":"socks","socks":"[::1]:988"}),
    )?);
    let mut rules = vec![];
    let mut out = vec![];
    configure(&settings, &["http".into()], &mut rules, &mut out)?;
    let filter: Vec<_> = rules
        .iter()
        .filter(|r| r["inboundTag"] == json!(["dpi-resolved"]))
        .collect();
    assert_eq!(filter.len(), 3);
    assert_eq!(filter[0]["outboundTag"], "block");
    assert_eq!(filter[1]["outboundTag"], "dpi-local");
    assert_eq!(filter[2]["outboundTag"], "block");
    assert_eq!(
        out.iter().find(|v| v["tag"] == "direct-dpi").unwrap()["settings"]["domainStrategy"],
        "ForceIP"
    );
    Ok(())
}

#[test]
fn packet_mark_is_confined_to_the_optional_exit() -> Result<()> {
    let mut settings = Settings::default();
    settings.routing.default = DefaultRoute::Direct;
    for mark in [0, 0x4000_0100] {
        settings.direct_bypass = Some(DirectBypass::Mark { mark });
        assert!(validate(&settings).is_err());
    }
    settings.direct_bypass = Some(DirectBypass::Mark { mark: 256 });
    let mut out = vec![];
    configure(&settings, &["http".into()], &mut vec![], &mut out)?;
    assert_eq!(out.len(), 2);
    for exit in out {
        let mark = &exit["streamSettings"]["sockopt"]["mark"];
        if exit["tag"] == "direct-dpi" {
            assert_eq!(mark, 256);
        } else {
            assert!(mark.is_null());
        }
    }
    Ok(())
}

#[test]
fn service_listeners_require_distinct_ports_and_independent_routes() -> Result<()> {
    let mut settings = Settings {
        subscription_url: "https://example.invalid/list".into(),
        services: vec![Service {
            domains: Vec::new(),
            listen: Some(ServiceListen {
                http_port: Some(18081),
                socks_port: Some(18082),
            }),
            ..example()
        }],
        ..Default::default()
    };
    settings.validate_for_save()?;
    let invalid = |listen| {
        let mut invalid = settings.clone();
        invalid.services[0].listen = Some(listen);
        assert!(invalid.validate_for_save().is_err());
    };
    invalid(ServiceListen::default());
    for port in [0, 10808, 10809, 18082] {
        invalid(ServiceListen {
            http_port: Some(port),
            socks_port: Some(18082),
        });
    }
    assert!(serde_json::from_value::<ServiceListen>(json!({"mixed_port":18083})).is_err());
    assert!(serde_json::from_value::<ServiceListen>(json!({"http_port":65536})).is_err());
    settings.services[0].own_route = false;
    assert!(settings.validate_for_save().is_err());
    settings.services[0].own_route = true;
    settings.services.push(Service {
        name: "Two".into(),
        ..settings.services[0].clone()
    });
    assert!(settings.validate_for_save().is_err());
    settings.services.pop();
    settings.metrics_listen = Some("127.0.0.1:18082".into());
    assert!(settings.validate_for_save().is_err());
    settings.metrics_listen = None;
    settings.direct_bypass = Some(DirectBypass::Socks {
        socks: "127.0.0.1:18081".parse()?,
    });
    assert!(settings.validate_for_save().is_err());
    settings.direct_bypass = None;
    settings.listen_address = "0.0.0.0".parse()?;
    assert!(settings.validate_for_save().is_err());
    settings.proxy_auth = Some(crate::storage::ProxyAuth {
        username: "a".into(),
        password: "b".into(),
    });
    settings.validate_for_save()?;
    Ok(())
}

#[test]
fn blocked_preset_needs_both_files_and_preserves_blocks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut settings = Settings {
        geo_dir: Some(dir.path().to_string_lossy().into_owned()),
        services: vec![example()],
        ..Default::default()
    };
    settings.routing.block.push("full:blocked.example".into());
    settings.routing.direct.push("10.0.0.0/8".into());
    settings.routing.proxy.push("full:old.example".into());
    let saved = settings.routing.clone();
    assert!(blocked_only(&settings).is_err());
    std::fs::write(dir.path().join("geosite.dat"), [])?;
    assert!(blocked_only(&settings).is_err());
    std::fs::write(dir.path().join("geoip.dat"), [])?;
    let preset = blocked_only(&settings)?;
    assert_eq!(settings.routing, saved);
    assert_eq!(preset.block, saved.block);
    assert_eq!(preset.default, DefaultRoute::Direct);
    assert!(preset.direct.is_empty());
    assert_eq!(preset.proxy, ["geosite:ru-blocked", "geoip:ru-blocked"]);
    settings.routing = preset;
    let mut rules = Vec::new();
    configure(&settings, &["http".into()], &mut rules, &mut Vec::new())?;
    assert_eq!(rules[0]["outboundTag"], "block");
    assert_eq!(rules[1]["balancerTag"], service_tag(0));
    assert_eq!(rules.last().unwrap()["outboundTag"], "direct");
    Ok(())
}

#[test]
fn service_domains_and_networks_match_independently_on_the_same_route() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("geoip.dat"), b"\x0a\x04\x0a\x02ZZ")?;
    let settings = Settings {
        geo_dir: Some(dir.path().to_string_lossy().into_owned()),
        services: vec![Service {
            domains: [
                "domain:example.org",
                "192.0.2.0/24",
                "2001:db8::/32",
                "geoip:zz",
            ]
            .map(str::to_owned)
            .into(),
            ..example()
        }],
        ..Default::default()
    };
    validate(&settings)?;
    let mut rules = Vec::new();
    configure(&settings, &["socks".into()], &mut rules, &mut Vec::new())?;
    assert_eq!(rules[0]["domain"], json!(["domain:example.org"]));
    assert!(rules[0].get("ip").is_none());
    assert_eq!(
        rules[1]["ip"],
        json!(["192.0.2.0/24", "2001:db8::/32", "geoip:zz"])
    );
    assert!(rules[1].get("domain").is_none());
    assert!(rules[..2].iter().all(|r| r["balancerTag"] == "svc-0"));
    assert_eq!(rules[2]["balancerTag"], "main");
    Ok(())
}
