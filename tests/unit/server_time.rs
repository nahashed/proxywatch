use super::*;

#[test]
fn moscow_zoneinfo_uses_the_offset_at_the_event() {
    let zone = configured_zone("Europe/Moscow").unwrap();
    assert_eq!(
        event_time(Language::Ru, 1_795_100_520, Some(&zone)).as_deref(),
        Some("19.11.2026 18:02 MSK (UTC+03:00)")
    );
    // Moscow repeated the hour from 01:00 to 01:59 on 26 October 2014.
    for (seconds, offset) in [(1_414_272_600, "+04:00"), (1_414_276_200, "+03:00")] {
        let local = event_time(Language::En, seconds, Some(&zone)).unwrap();
        assert_eq!(local, format!("2014-10-26 01:30 MSK (UTC{offset})"));
    }
}

#[test]
fn local_calendar_crosses_midnight_and_skips_the_dst_gap() {
    let zone = configured_zone("EST5EDT,M3.2.0/2,M11.1.0/2").unwrap();
    for (seconds, expected) in [
        (1_772_953_140, "2026-03-08 01:59 EST (UTC-05:00)"),
        (1_772_953_200, "2026-03-08 03:00 EDT (UTC-04:00)"),
        (1_795_047_300, "2026-11-18 19:15 EST (UTC-05:00)"),
    ] {
        assert_eq!(
            event_time(Language::En, seconds, Some(&zone)).as_deref(),
            Some(expected)
        );
    }
}

#[test]
fn utc_survives_an_unknown_zone_and_is_never_duplicated() {
    for value in ["", "UTC0", ":Missing/Zone"] {
        let zone = server_zone(Some(OsStr::new(value)));
        assert_eq!(
            event_time(Language::En, 0, zone.as_ref()).as_deref(),
            Some("1970-01-01 00:00 UTC")
        );
    }
    assert_eq!(event_time(Language::Ru, u64::MAX, None), None);
}

#[test]
fn configured_zone_rejects_paths_and_malformed_rules() {
    for value in [
        "",
        "Europe/Unknown",
        "MSK-3\n",
        "UTC0\0",
        "/usr/share/zoneinfo/UTC",
        ":/usr/share/zoneinfo/UTC",
        "../zoneinfo/UTC",
        "Europe/../UTC",
    ] {
        assert!(configured_zone(value).is_none(), "{value}");
    }
}
