use super::*;

#[test]
fn restore_diagnostics_only_export_known_fields() {
    for (tool, table, command, expected) in [
        (
            "iptables-restore",
            "nat",
            FirewallCommand::IptablesRestore,
            FirewallTable::Nat,
        ),
        (
            "ip6tables-restore",
            "mangle",
            FirewallCommand::Ip6tablesRestore,
            FirewallTable::Mangle,
        ),
        (
            "iptables-restore",
            "raw",
            FirewallCommand::IptablesRestore,
            FirewallTable::Raw,
        ),
    ] {
        let failure = command_failure(
            tool,
            &format!("*{table}\nprivate-input\nCOMMIT\n"),
            Some(4),
            "Another app is currently holding the xtables lock: private-output",
        )
        .unwrap();
        assert_eq!(failure.command, command);
        assert_eq!(failure.table, expected);
        assert_eq!(failure.error, FirewallError::XtablesLock);
        assert_eq!(failure.exit_code, Some(4));
        assert!(!serde_json::to_string(&failure).unwrap().contains("private"));
    }
    assert!(command_failure("ip", "*nat", Some(4), "").is_none());
    assert!(command_failure("iptables-restore", "*foreign", Some(4), "").is_none());
}

const ADDRESS: &str = "2: lan0@if5: <UP>
    inet 172.24.2.1/24 brd 172.24.2.255 scope global lan0
    inet6 2001:db8:1::1/64 scope global
3: wan0: <UP>
    inet 198.51.100.1/24 scope global wan0
    inet6 2001:db8:2::1/64 scope global";

fn config() -> Intercept {
    Intercept {
        interface: "lan0".into(),
        ipv4_only: false,
        sources: vec!["172.24.2.0/24".into(), "2001:db8:1::/64".into()],
        scope: Scope::Selected,
        udp: true,
        dns: None,
        min_available_mib: None,
        relay: Default::default(),
        probe: Default::default(),
    }
}

fn owner() -> Owner {
    Owner {
        interface: "lan0".into(),
        dns: true,
        restore_localnet: false,
        marker: 0x4123abcd,
        management_tls: false,
        families: vec![Family::V4, Family::V6],
    }
}

#[test]
fn selected_intercepts_dns_and_fake_ranges_before_private_exclusions() -> Result<()> {
    let cfg = config();
    let lan = Lan::read(&cfg, ADDRESS)?;
    let owner = owner();
    let networks = ["203.0.113.9".into(), "2001:db8:3::/64".into()];
    let v4 = owner.plan(Family::V4, &lan, &cfg, &networks, [101, 102, 103])?;
    assert!(v4.contains("-s 172.24.2.0/24 -j PW_INTERCEPT"));
    assert!(v4.contains("-d 198.51.100.1/32 -j RETURN"));
    assert!(v4.contains("-d 172.24.2.0/24 -j RETURN"));
    assert!(v4.contains("-d 203.0.113.9/32 -j TPROXY"));
    assert!(v4.contains("-d 198.18.0.0/15 -j TPROXY"));
    assert_eq!(v4.matches("--dport 53").count(), 2);
    assert!(!v4.contains("2001:db8"));
    let v6 = owner.plan(Family::V6, &lan, &cfg, &networks, [101, 102, 103])?;
    assert!(v6.contains("-s 2001:db8:1::/64 -j PW_INTERCEPT"));
    assert!(v6.contains("-d 2001:db8:3::/64 -j TPROXY"));
    assert!(v6.contains("-d 2001:db8:2::1/128 -j RETURN"));
    assert!(v6.find("-d fc00::/18 -j TPROXY").unwrap() < v6.find("-d fc00::/7 -j RETURN").unwrap());
    for plan in [&v4, &v6] {
        assert!(!plan.contains("--on-port 103"));
        assert_eq!(plan.matches("--dport 53 -j RETURN").count(), 2);
    }
    let dns = owner.dns_plan(Family::V4, &lan);
    assert!(
        dns.contains("-s 172.24.2.0/24 -p udp --dport 53 -j DNAT --to-destination 127.0.0.1:39153")
    );
    assert!(!dns.contains("2001:db8"));
    assert!(
        owner
            .dns_plan(Family::V6, &lan)
            .contains("-s 2001:db8:1::/64 -p tcp --dport 53 -j REDIRECT --to-ports 39153")
    );
    assert!(!v6.contains("172.24"));
    Ok(())
}

#[test]
fn all_traffic_can_omit_udp_and_does_not_redirect_dns_separately() -> Result<()> {
    let mut cfg = config();
    cfg.scope = Scope::All;
    cfg.udp = false;
    cfg.sources.clear();
    let lan = Lan::read(&cfg, ADDRESS)?;
    for family in [Family::V4, Family::V6] {
        let rules = owner().plan(family, &lan, &cfg, &[], [101, 0, 0])?;
        assert!(!rules.contains("--dport") && !rules.contains("udp"));
        assert_eq!(rules.matches("-j TPROXY").count(), 1);
        assert!(rules.rfind("-j RETURN").unwrap() < rules.find("-j TPROXY").unwrap());
    }
    Ok(())
}

#[test]
fn source_restrictions_do_not_expand_to_unrelated_networks() -> Result<()> {
    let mut cfg = config();
    cfg.sources.pop();
    assert!(Lan::read(&cfg, ADDRESS).is_err());
    let link_local = ADDRESS.replace("2001:db8:1::1/64 scope global", "fe80::1/64 scope link");
    let lan = Lan::read(&cfg, &link_local)?;
    assert!(lan.serves(Family::V4));
    assert!(!lan.serves(Family::V6));
    cfg.interface = "lan+".to_owned();
    assert!(Lan::read(&cfg, &link_local).is_err());
    cfg.interface = "lan0 -j ACCEPT".into();
    assert!(Lan::read(&cfg, &link_local).is_err());
    Ok(())
}

#[test]
fn ipv4_only_limits_dns_and_data_to_listed_hosts_on_dual_stack_lans() -> Result<()> {
    let mut cfg = config();
    cfg.sources = vec![
        "172.24.2.10".into(),
        "172.24.2.11/32".into(),
        "172.24.2.12/32".into(),
    ];
    let json = serde_json::to_value(&cfg)?;
    assert!(json.get("ipv4_only").is_none());
    let mut cfg: Intercept = serde_json::from_value(json)?;
    assert!(Lan::read(&cfg, ADDRESS).is_err());
    cfg.ipv4_only = true;
    let mut settings = crate::storage::Settings::default();
    settings.routing.default = crate::routing::DefaultRoute::Direct;
    cfg.validate(&settings)?;
    let lan = Lan::read(&cfg, ADDRESS)?;
    assert!(lan.serves(Family::V4));
    assert!(!lan.serves(Family::V6));
    let owner = owner();
    let plan = owner.plan(Family::V4, &lan, &cfg, &[], [101, 102, 103])?;
    let dns = owner.dns_plan(Family::V4, &lan);
    assert_eq!(plan.matches("-j PW_INTERCEPT").count(), 3);
    assert_eq!(dns.matches("-j DNAT").count(), 6);
    for id in 10..=12 {
        let source = format!("-s 172.24.2.{id}/32 ");
        assert!(plan.contains(&format!("{source}-j PW_INTERCEPT")));
        assert_eq!(dns.matches(&source).count(), 2);
    }
    for sources in [
        vec![],
        vec!["0.0.0.0/0"],
        vec!["172.24.2.0/24"],
        vec!["172.24.2.10", "2001:db8:1::10"],
    ] {
        cfg.sources = sources.into_iter().map(String::from).collect();
        assert!(cfg.validate(&settings).is_err());
        assert!(Lan::read(&cfg, ADDRESS).is_err());
    }
    Ok(())
}

#[test]
fn cleanup_matches_only_owned_routes_and_ignores_absent_journals() -> Result<()> {
    let o = owner();
    let rule = "19191: from all fwmark 0x4123abcd lookup 192";
    assert!(o.owns_rule(rule));
    for other in [
        rule.replace("19191:", "3:"),
        rule.replace("abcd", "ffff"),
        rule.replace("192", "191"),
    ] {
        assert!(reserved(&other) && !o.owns_rule(&other));
    }
    assert!(!reserved("100: from all lookup 1920"));
    let route = format!("local default dev lo scope host metric {}", o.marker);
    assert!(o.owns_route(&route));
    assert!(!o.owns_route(&route.replace("dev lo", "dev lan0")));
    assert!(!o.owns_route(&format!("{route}0")));
    let dir = tempfile::tempdir()?;
    cleanup(dir.path())?;
    cleanup(dir.path())?;
    assert!(load(dir.path())?.is_none());
    Ok(())
}

#[test]
fn management_https_exception_requires_the_exact_gateway_mark() -> Result<()> {
    let mut gateway: Owner =
        serde_json::from_str(r#"{"interface":"lan0","marker":1092856781,"families":["V4"]}"#)?;
    assert!(gateway.tls_rule(Family::V4).is_none());
    gateway.management_tls = true;
    assert!(gateway.tls_rule(Family::V6).is_none());
    assert_eq!(
        gateway.tls_rule(Family::V4).unwrap(),
        format!(
            "_NDM_HTTP_INPUT_TLS_ -i lan0 -p tcp --dport 443 -m mark --mark {}/0xffffffff -j RETURN",
            gateway.mark()
        )
    );
    Ok(())
}

#[test]
fn volatile_records_survive_a_process_restart_and_reject_symlinks() -> Result<()> {
    use std::os::unix::fs::symlink;
    let ram = tempfile::tempdir()?;
    let config = tempfile::tempdir()?;
    let runtime = volatile_directory(ram.path(), config.path(), true)?;
    assert_ne!(runtime, volatile_directory(ram.path(), ram.path(), false)?);
    save(&runtime, JOURNAL, &owner())?;
    assert!(load(config.path())?.is_none());
    let alias = ram.path().join("config");
    symlink(config.path(), &alias)?;
    let recovered = volatile_directory(ram.path(), &alias, false)?;
    assert_eq!(load(&recovered)?.unwrap().marker, owner().marker);
    fs::remove_dir_all(&runtime)?;
    symlink(config.path(), &runtime)?;
    assert!(volatile_directory(ram.path(), config.path(), false).is_err());
    assert!(volatile_directory(ram.path(), config.path(), true).is_err());
    Ok(())
}

#[test]
fn entware_hook_uses_the_default_volatile_directory() -> Result<()> {
    let hook = include_str!("../../deploy/entware/95-proxywatch.sh");
    let name = runtime_name(Path::new("/opt/etc/proxywatch"))?;
    assert!(hook.contains(&format!("runtime=/tmp/{name}\n")));
    Ok(())
}

#[test]
fn cleanup_rechecks_busy_rules_and_preserves_the_trigger() {
    let mut attempts = 0;
    let error = detach(|| {
        attempts += 1;
        let failure = command_failure(
            "ip6tables",
            "-t nat -S PREROUTING",
            Some(if attempts == 1 { 4 } else { 1 }),
            "private error",
        )
        .unwrap();
        Err(anyhow::Error::msg(failure).context("private context"))
    })
    .unwrap_err();
    assert_eq!(attempts, 2);
    let issue = cleanup_issue(&error, Reason::Dns).unwrap();
    assert_eq!(issue.family, FirewallFamily::Ipv6);
    assert_eq!(issue.rule, FirewallRule::DnsRedirect);
    let report = serde_json::to_value(issue).unwrap();
    assert_eq!(
        report["cleanup_failure"],
        serde_json::json!({
            "trigger":"dns", "command":"ip6tables", "operation":"list",
            "table":"nat", "exit_code":1, "error":"other"
        })
    );
    assert_eq!(
        serde_json::from_value::<FirewallIssue>(report).unwrap(),
        issue
    );
}
