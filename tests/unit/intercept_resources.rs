use super::*;

#[test]
fn process_time_survives_spaces_and_parentheses_in_the_command_name() {
    let stat = "4242 (x ray) (v2)) S 1 4242 4242 0 -1 4194560 900 0 3 0 1234 566 0 0 20 0 9 0 100";
    assert_eq!(cpu_ticks(stat), Some(1800));
    assert_eq!(cpu_ticks("4242 (xray) S 1 2 3"), None);
    assert_eq!(cpu_ticks("4242 xray S"), None);
}

#[test]
fn conntrack_columns_follow_the_header_and_sum_every_cpu() {
    let current = "entries  clashres found new invalid ignore delete chainlength insert insert_failed drop early_drop\n\
        0000002a  00000000 00000000 00000000 00000010 00000000 00000000 00000000 00000000 00000003 00000001 00000000\n\
        0000002a  00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 0000000a 00000000 00000000\n";
    assert_eq!(conntrack(current, "insert_failed"), Some(13));
    assert_eq!(conntrack(current, "drop"), Some(1));
    let older = "entries searched found new invalid ignore delete delete_list insert insert_failed drop\n\
        00000001 00000000 00000000 00000000 00000000 00000000 00000000 00000000 00000000 000000ff 00000002\n";
    assert_eq!(conntrack(older, "insert_failed"), Some(255));
    assert_eq!(conntrack(older, "missing"), None);
    assert_eq!(conntrack("insert_failed\nnot-hex\n", "insert_failed"), None);
    assert_eq!(conntrack("", "insert_failed"), None);
}

#[test]
fn available_memory_is_read_in_kibibytes() {
    let info = "MemTotal: 254640 kB\nMemFree: 78 kB\nMemAvailable:   71492 kB\n";
    assert_eq!(available_kib(info), Some(71492));
    assert_eq!(available_kib("MemTotal: 254640 kB\n"), None);
}

#[test]
fn change_covers_the_interval_and_tolerates_counter_resets() {
    let before = Resources {
        xray_cpu_ticks: Some(1000),
        conntrack_insert_failed: Some(7),
        conntrack_drop: None,
        ..Default::default()
    };
    let after = Resources {
        available_kib: Some(71492),
        xray_cpu_ticks: Some(1290),
        conntrack_insert_failed: Some(3),
        conntrack_drop: Some(4),
        change: None,
    };
    let sampled = after.since(before, Duration::from_millis(3010));
    assert_eq!(
        sampled.change,
        Some(ResourceChange {
            elapsed_ms: 3010,
            xray_cpu_ticks: 290,
            conntrack_insert_failed: 0,
            conntrack_drop: 0,
        })
    );
    assert_eq!(sampled.available_kib, Some(71492));
}
