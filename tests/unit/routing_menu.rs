use super::*;
use std::collections::HashSet;

#[test]
fn every_service_preset_has_domain_rules_and_a_matching_https_check() {
    let mut names = HashSet::new();
    let mut domains = HashSet::new();
    for i in 0..SERVICES.len() {
        let s = new_service(i, 300, &Categories::new());
        assert!(!s.name.is_empty());
        assert!(names.insert(s.name));
        assert!(s.own_route);
        assert!(!s.allow_direct && !s.allow_direct_bypass);
        assert_eq!(s.interval_seconds, 300);
        let target = Url::parse(&s.check_url).unwrap();
        assert_eq!(target.scheme(), "https");
        let host = target.host_str().unwrap();
        let mut matches = false;
        for rule in s.domains {
            let Some(domain) = rule.strip_prefix("domain:") else {
                assert!(TELEGRAM_NETWORKS.contains(&rule.as_str()));
                continue;
            };
            assert!(domains.insert(rule.clone()));
            matches |= host == domain || host.ends_with(&format!(".{domain}"));
        }
        assert!(matches);
    }
    assert_eq!(names.len(), PRESETS.len());
}

#[test]
fn a_custom_service_starts_in_diagnostic_mode() {
    let service = new_service(SERVICES.len(), 60, &Categories::new());
    assert!(!service.own_route && !service.allow_direct && service.domains.is_empty());
    assert!(service.name.is_empty() && service.check_url.is_empty());
    assert_eq!(service.interval_seconds, 60);
}

#[test]
fn service_status_shows_the_route_without_terminal_escape_sequences() {
    for lang in [Language::En, Language::Ru] {
        let mut state = ServiceState {
            active: Some("Test\u{1b} node".into()),
            ..Default::default()
        };
        let row = service_status(lang, 1, "Test\r\n service", &state);
        assert!(row.contains(tui!(lang, pending)));
        assert!(row.contains("Test service") && !row.contains("Test node"));
        state.checked_at = 123;
        state.available = true;
        let row = service_status(lang, 1, "Test\r\n service", &state);
        assert!(!row.chars().any(char::is_control));
        assert!(row.contains("Test node"));
        state.direct = true;
        let row = service_status(lang, 2, "Test service", &state);
        assert!(row.contains('2') && row.contains(probe_label(lang, true)));
        assert!(row.contains(tui!(lang, route_direct)));
        assert!(!row.contains("Test node"));
        state.direct = false;
        state.active = None;
        state.direct_bypass = true;
        let row = service_status(lang, 2, "Test service", &state);
        assert!(row.contains(tui!(lang, route_direct_bypass)));
        state.available = false;
        state.direct_bypass = false;
        let row = service_status(lang, 2, "Test service", &state);
        assert!(row.contains(tui!(lang, unavailable)) && !row.contains("Test node"));
    }
}

#[test]
fn presets_use_available_categories_and_keep_short_lists_for_missing_ones() -> Result<()> {
    let dir = tempfile::tempdir()?;
    std::fs::write(dir.path().join("geosite.dat"), b"\x0a\x08\x0a\x06OPENAI")?;
    let categories = geo::categories(dir.path().to_str());
    for (i, &(name, category, fallback)) in SERVICES.iter().enumerate() {
        let service = new_service(i, 60, &categories);
        if name == "OpenAI" {
            assert_eq!(service.domains, ["geosite:openai"]);
        } else {
            assert!(
                service
                    .domains
                    .iter()
                    .map(String::as_str)
                    .take(fallback.len())
                    .eq(fallback.iter().copied())
            );
        }
        let with_category = new_service(i, 60, &Categories::from([category.to_owned()]));
        assert_eq!(with_category.domains[0], category);
        let networks = if name == "Telegram" {
            TELEGRAM_NETWORKS
        } else {
            &[]
        };
        for preset in [service, with_category] {
            assert!(
                preset
                    .domains
                    .iter()
                    .filter(|s| s.contains('/'))
                    .map(String::as_str)
                    .eq(networks.iter().copied())
            );
        }
    }
    Ok(())
}

#[test]
fn category_search_handles_partial_names_prefixes_and_empty_queries() {
    let categories = Categories::from(["geosite:example".into(), "geoip:zz".into()]);
    assert_eq!(search_categories(&categories, " AMp "), ["geosite:example"]);
    assert_eq!(search_categories(&categories, "GEOIP:"), ["geoip:zz"]);
    assert!(search_categories(&categories, "missing").is_empty());
    assert_eq!(
        search_categories(&categories, ""),
        ["geoip:zz", "geosite:example"]
    );
}
