/// The child must retain CAP_NET_ADMIN across exec. Non-root processes
/// need it in their ambient set as well as their effective set.
pub(crate) fn can_administer_network() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/self/status").is_ok_and(|s| has_admin(&s))
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

#[cfg(any(target_os = "linux", test))]
fn has_admin(status: &str) -> bool {
    let field = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .map(str::trim)
    };
    let capable = |key| {
        field(key)
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .is_some_and(|bits| bits & (1 << 12) != 0)
    };
    let root = field("Uid:").and_then(|ids| ids.split_whitespace().nth(1)) == Some("0");
    capable("CapEff:") && (capable("CapAmb:") || (root && capable("CapBnd:")))
}

#[cfg(test)]
#[test]
fn child_needs_network_admin_after_exec() {
    assert!(!has_admin("Uid: 0 0 0 0\nCapEff: 0000\nCapBnd: ffff"));
    assert!(has_admin("Uid: 0 0 0 0\nCapEff: 1000\nCapBnd: ffff"));
    assert!(!has_admin("Uid: 1 1 1 1\nCapEff: 1000\nCapAmb: 0000"));
    assert!(has_admin("Uid: 1 1 1 1\nCapEff: 1000\nCapAmb: 1000"));
}
