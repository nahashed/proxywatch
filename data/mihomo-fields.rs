pub(super) const COMMON: &[&str] = &[
    "name",
    "type",
    "server",
    "port",
    "udp",
    "smux",
    "ip-version",
    "packet-encoding",
    "serverDescription",
    "tfo",
    "mptcp",
];

pub(super) const DISABLED_ONLY: &[&str] = &[
    "skip-cert-verify",
    "allow-insecure",
    "allowInsecure",
    "insecure",
    "skipCertVerify",
];

pub(super) const BLOCKED: &[&str] = &[
    "plugin",
    "plugin-opts",
    "dialer-proxy",
    "certificate",
    "private-key",
    "ca",
    "ca-str",
    "routing-mark",
    "interface-name",
    "client-cert",
    "client-key",
    "ech-opts",
    "shadow-tls-opts",
    "restls-opts",
    "jls-opts",
];

pub(super) const TLS: &[&str] = &[
    "tls",
    "servername",
    "sni",
    "client-fingerprint",
    "fingerprint",
    "alpn",
    "verify-peer-cert-by-name",
    "name-cert-verify",
    "ech-config-list",
];

pub(super) const TRANSPORT: &[&str] = &[
    "network",
    "ws-opts",
    "http-opts",
    "http-upgrade-opts",
    "grpc-opts",
    "xhttp-opts",
    "reality-opts",
];

pub(super) const REALITY: &[&str] = &[
    "public-key",
    "short-id",
    "support-x25519mlkem768",
    "spider-x",
    "mldsa65-verify",
];

pub(super) const HYSTERIA2: &[&str] = &[
    "password",
    "obfs",
    "obfs-password",
    "up",
    "down",
    "bbr-profile",
    "ports",
    "hop-interval",
];

pub(super) const XHTTP_EXTRA: &[(&str, &str)] = &[
    ("headers", "headers"),
    ("x-padding-bytes", "xPaddingBytes"),
    ("no-grpc-header", "noGRPCHeader"),
    ("no-sse-header", "noSSEHeader"),
    ("sc-max-each-post-bytes", "scMaxEachPostBytes"),
    ("sc-min-posts-interval-ms", "scMinPostsIntervalMs"),
    ("sc-max-buffered-posts", "scMaxBufferedPosts"),
    ("sc-stream-up-server-secs", "scStreamUpServerSecs"),
    ("x-padding-obfs-mode", "xPaddingObfsMode"),
    ("x-padding-key", "xPaddingKey"),
    ("x-padding-header", "xPaddingHeader"),
    ("x-padding-placement", "xPaddingPlacement"),
    ("x-padding-method", "xPaddingMethod"),
    ("uplink-http-method", "uplinkHTTPMethod"),
    ("session-placement", "sessionIDPlacement"),
    ("session-key", "sessionIDKey"),
    ("session-table", "sessionIDTable"),
    ("session-length", "sessionIDLength"),
    ("seq-placement", "seqPlacement"),
    ("seq-key", "seqKey"),
    ("uplink-data-placement", "uplinkDataPlacement"),
    ("uplink-data-key", "uplinkDataKey"),
    ("uplink-chunk-size", "uplinkChunkSize"),
];

pub(super) const XMUX: &[(&str, &str)] = &[
    ("max-concurrency", "maxConcurrency"),
    ("max-connections", "maxConnections"),
    ("c-max-reuse-times", "cMaxReuseTimes"),
    ("h-max-request-times", "hMaxRequestTimes"),
    ("h-max-reusable-secs", "hMaxReusableSecs"),
    ("h-keep-alive-period", "hKeepAlivePeriod"),
];
