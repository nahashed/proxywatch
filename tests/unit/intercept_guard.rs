use super::has_headroom;

#[test]
fn default_reserves_fifteen_percent_after_staging() {
    let info = "MemTotal: 254640 kB\nMemFree: 78 kB\nMemAvailable: 39196 kB\n";
    assert!(has_headroom(info, None, 1000));
    assert!(!has_headroom(info, None, 1001));
    assert!(!has_headroom(info, None, u64::MAX));
    assert!(!has_headroom("MemAvailable: 1234 kB", None, 0));
    assert!(!has_headroom("MemTotal: 1234 kB", None, 0));
    assert!(!has_headroom(
        "MemTotal: 101 kB\nMemAvailable: 15 kB",
        None,
        0
    ));
}

#[test]
fn explicit_mib_threshold_overrides_fraction() {
    let info = "MemTotal: 1048576 kB\nMemAvailable: 32768 kB";
    assert!(has_headroom(info, Some(32), 0));
    assert!(!has_headroom(info, Some(32), 1));
    assert!(!has_headroom(info, Some(u64::MAX), 0));
}
