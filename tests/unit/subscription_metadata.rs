use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

#[test]
fn headers_decode_profile_usage_and_hwid_policy() {
    let mut headers = HeaderMap::new();
    let encoded = |s: &str| format!("base64:{}", STANDARD.encode(s)).parse().unwrap();
    headers.insert("profile-title", encoded("Профиль"));
    headers.insert("announce", encoded("Hello\r\nworld"));
    headers.insert("profile-update-interval", "12".parse().unwrap());
    headers.insert(
        "subscription-userinfo",
        "download=110; upload = 4; total=500; expire=1924992000"
            .parse()
            .unwrap(),
    );
    headers.insert("subscription-refill-date", "1900000000000".parse().unwrap());
    headers.insert("x-hwid-active", "true".parse().unwrap());
    headers.insert("x-hwid-limit", "5".parse().unwrap());
    headers.insert(
        "support-url",
        "https://example.invalid/support".parse().unwrap(),
    );
    headers.insert(
        "profile-web-page-url",
        "https://example.invalid/profile".parse().unwrap(),
    );
    let meta = Metadata::read(&headers).unwrap();
    assert_eq!(meta.title.as_deref(), Some("Профиль"));
    assert_eq!(meta.announce.as_deref(), Some("Hello world"));
    assert_eq!(meta.expire_at, Some(1924992000));
    assert_eq!(meta.refill_at, Some(1900000000));
    assert_eq!((meta.used_bytes, meta.total_bytes), (Some(114), Some(500)));
    assert_eq!(meta.hwid_active, Some(true));
    assert_eq!(meta.hwid_limit, Some(5));
    assert_eq!(
        meta.support_url.as_deref(),
        Some("https://example.invalid/support")
    );
    assert!(meta.profile_web_page_url.is_some());
    assert!(!meta.rejected());
    let mut settings = Settings {
        honor_profile_update_interval: true,
        refresh_seconds: 90,
        ..Default::default()
    };
    assert_eq!(meta.refresh_seconds(&settings), 43200);
    headers.insert("profile-update-interval", "0".parse().unwrap());
    assert_eq!(
        Metadata::read(&headers).unwrap().refresh_seconds(&settings),
        300
    );
    settings.honor_profile_update_interval = false;
    assert_eq!(meta.refresh_seconds(&settings), 90);
}

#[test]
fn unlimited_plans_and_boolean_hwid_flags_are_supported() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "subscription-userinfo",
        "upload=0; download=0; total=0; expire=0".parse().unwrap(),
    );
    headers.insert("x-hwid-limit", "true".parse().unwrap());
    headers.insert("x-hwid-not-supported", "1".parse().unwrap());
    let meta = Metadata::read(&headers).unwrap();
    assert_eq!(
        (meta.used_bytes, meta.total_bytes, meta.expire_at),
        (Some(0), None, None)
    );
    assert_eq!(meta.hwid_limit_enabled, Some(true));
    assert_eq!(meta.hwid_limit, None);
    assert!(meta.rejected());
}

#[test]
fn malformed_headers_do_not_leak_credentials_or_invent_values() {
    let mut headers = HeaderMap::new();
    for (name, value) in [
        (
            "subscription-userinfo",
            "upload=18446744073709551615;download=2;expire=-1;total=bogus",
        ),
        ("profile-update-interval", "18446744073709551615"),
        ("profile-title", "base64:!invalid"),
        ("announce", "https://example.invalid/private"),
        ("profile-web-page-url", "https://user:token@example.invalid"),
        ("support-url", "file:///tmp/data"),
        ("x-hwid-limit", "-1"),
    ] {
        headers.insert(name, value.parse().unwrap());
    }
    assert!(Metadata::read(&headers).is_none());
    for label in ["\u{1b}[H", "malicious\u{202e}text", "\u{0000}"] {
        headers.insert(
            "announce",
            format!("base64:{}", STANDARD.encode(label))
                .parse()
                .unwrap(),
        );
        assert!(Metadata::read(&headers).is_none());
    }
}
