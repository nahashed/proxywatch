//! The per-installation chain is the ownership token. Build it together with
//! the reserved chain in one restore transaction, before attaching any traffic.
mod dns;
mod marks;
mod repair;
use super::{
    CleanupFailure, FirewallCommand, FirewallError, FirewallFailure, FirewallFamily, FirewallIssue,
    FirewallOperation, FirewallRule, FirewallTable, Intercept, Reason, Scope,
};
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
pub(super) use repair::Installed;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    net::IpAddr,
    path::Path,
    process::{Command, Stdio},
};

const CHAIN: &str = "PW_INTERCEPT";
const TABLE: &str = "192";
const PRIORITY: &str = "19191";
const MANAGEMENT_TLS: &str = "_NDM_HTTP_INPUT_TLS_";
const JOURNAL: &str = "intercept-owner.json";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn supported() -> impl Iterator<Item = Self> {
        let ipv6 = super::ipv6();
        [Self::V4, Self::V6]
            .into_iter()
            .filter(move |family| *family == Self::V4 || ipv6)
    }

    fn tool(self) -> &'static str {
        match self {
            Self::V4 => "iptables",
            Self::V6 => "ip6tables",
        }
    }

    fn flag(self) -> &'static str {
        match self {
            Self::V4 => "-4",
            Self::V6 => "-6",
        }
    }

    fn accepts(self, ip: IpAddr) -> bool {
        matches!(self, Self::V4) == ip.is_ipv4()
    }

    fn ip(self, args: &str) -> Result<String> {
        run("ip", &format!("{} {args}", self.flag()), None)
    }

    fn show(self, chain: &str) -> Result<String> {
        self.list("mangle", chain)
    }

    fn list(self, table: &str, chain: &str) -> Result<String> {
        run(self.tool(), &format!("-t {table} -S {chain}"), None)
    }

    fn restore(self, rules: &str, test: bool) -> Result<()> {
        let flags = if test {
            "--noflush --test"
        } else {
            "--noflush"
        };
        run(&format!("{}-restore", self.tool()), flags, Some(rules)).map(drop)
    }

    fn has_tls_rule(self, rule: &str) -> Result<bool> {
        match run(self.tool(), &format!("-t mangle -C {rule}"), None) {
            Ok(_) => Ok(true),
            Err(err) => {
                let message = err.to_string();
                if !busy(&err)
                    && [
                        "Bad rule",
                        "does a matching rule exist",
                        "No chain/target/match",
                        "No such file",
                    ]
                    .iter()
                    .any(|s| message.contains(s))
                {
                    Ok(false)
                } else {
                    Err(err)
                }
            }
        }
    }

    fn table(self) -> Result<String> {
        self.ip(&format!("route show table {TABLE}"))
    }
}

impl std::fmt::Display for FirewallFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{:?} {:?} failed ({:?})",
            self.command, self.table, self.error
        )
    }
}

fn command_failure(
    tool: &str,
    input: &str,
    exit_code: Option<i32>,
    stderr: &str,
) -> Option<FirewallFailure> {
    let command = match tool {
        "iptables-restore" => FirewallCommand::IptablesRestore,
        "ip6tables-restore" => FirewallCommand::Ip6tablesRestore,
        "iptables" => FirewallCommand::Iptables,
        "ip6tables" => FirewallCommand::Ip6tables,
        _ => return None,
    };
    let (table, operation) = match command {
        FirewallCommand::IptablesRestore | FirewallCommand::Ip6tablesRestore => {
            (input.lines().next()?.strip_prefix('*')?, None)
        }
        _ => {
            let mut args = input.strip_prefix("-t ")?.split_ascii_whitespace();
            let table = args.next()?;
            let operation = match args.next()? {
                "-S" => FirewallOperation::List,
                "-C" => FirewallOperation::Check,
                "-D" => FirewallOperation::Delete,
                _ => return None,
            };
            (table, Some(operation))
        }
    };
    let table = match table {
        "raw" => FirewallTable::Raw,
        "nat" => FirewallTable::Nat,
        "mangle" => FirewallTable::Mangle,
        _ => return None,
    };
    let error = if stderr.contains("xtables lock") {
        FirewallError::XtablesLock
    } else if stderr.contains("Resource temporarily unavailable")
        || stderr.contains("resource busy")
    {
        FirewallError::ResourceBusy
    } else if stderr.contains("Permission denied") || stderr.contains("Operation not permitted") {
        FirewallError::PermissionDenied
    } else {
        FirewallError::Other
    };
    Some(FirewallFailure {
        operation,
        command,
        table,
        exit_code,
        error,
    })
}

fn run(tool: &str, args: &str, input: Option<&str>) -> Result<String> {
    let mut child = Command::new(tool)
        .args(args.split_ascii_whitespace())
        .env("LC_ALL", "C")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("cannot start {tool}"))?;
    let write = input
        .zip(child.stdin.take())
        .map(|(data, mut pipe)| pipe.write_all(data.as_bytes()));
    let output = child.wait_with_output()?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        if tool == "ip"
            && args.contains("route show table")
            && message.contains("FIB table does not exist")
        {
            return Ok(String::new());
        }
        let error = format!("{tool} {args} failed: {}", message.trim());
        if let Some(failure) =
            command_failure(tool, input.unwrap_or(args), output.status.code(), &message)
        {
            return Err(anyhow::Error::msg(failure).context(error));
        }
        bail!(error);
    }
    write.transpose()?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn interface(name: &str) -> Result<()> {
    ensure!(
        (1..=15).contains(&name.len())
            && !name.starts_with('-')
            && name != "lo"
            && name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')),
        "invalid LAN interface"
    );
    Ok(())
}

fn net(value: &str) -> Result<IpNet> {
    Ok(if value.contains('/') {
        value.parse::<IpNet>()?.trunc()
    } else {
        IpNet::from(value.parse::<IpAddr>()?)
    })
}

#[derive(Default)]
struct Lan {
    local: BTreeSet<IpNet>,
    sources: BTreeSet<IpNet>,
}

impl Lan {
    fn read(cfg: &Intercept, addresses: &str) -> Result<Self> {
        interface(&cfg.interface)?;
        ensure!(
            cfg.valid_sources(),
            "IPv4-only interception requires explicit IPv4 hosts"
        );
        let mut lan = Self::default();
        for source in &cfg.sources {
            lan.sources.insert(net(source)?);
        }
        let mut found = false;
        let mut on_lan = false;
        for line in addresses.lines() {
            let mut fields = line.split_ascii_whitespace();
            let Some(key) = fields.next() else { continue };
            if key.trim_end_matches(':').parse::<u32>().is_ok() {
                let device = fields.next().unwrap_or_default().trim_end_matches(':');
                on_lan = device.split('@').next() == Some(&cfg.interface);
                found |= on_lan;
            } else if matches!(key, "inet" | "inet6") {
                // Point-to-point uplinks can print a bare address before "peer".
                let value = fields.next().context("missing interface address")?;
                let cidr = if value.contains('/') {
                    value.parse::<IpNet>()?
                } else {
                    net(value)?
                };
                if on_lan && key == "inet6" && line.contains("scope global") {
                    ensure!(
                        cfg.ipv4_only || lan.serves(Family::V6),
                        "the LAN has IPv6 but no IPv6 source is configured"
                    );
                }
                lan.local.insert(if on_lan {
                    cidr.trunc()
                } else {
                    IpNet::from(cidr.addr())
                });
            }
        }
        ensure!(found, "LAN interface does not exist");
        Ok(lan)
    }

    fn serves(&self, family: Family) -> bool {
        self.sources.is_empty() || self.sources.iter().any(|n| family.accepts(n.addr()))
    }
}

#[derive(Eq, PartialEq, Deserialize, Serialize)]
struct Owner {
    interface: String,
    marker: u32,
    families: Vec<Family>,
    #[serde(default)]
    management_tls: bool,
    #[serde(default)]
    dns: bool,
    #[serde(default)]
    restore_localnet: bool,
}

impl Owner {
    fn name(&self) -> String {
        format!("PW_IN_{:08x}", self.marker)
    }

    fn mark(&self) -> String {
        format!("0x{:x}", self.marker)
    }

    fn plan(
        &self,
        family: Family,
        lan: &Lan,
        config: &Intercept,
        networks: &[String],
        ports: [u16; 3],
    ) -> Result<String> {
        use std::fmt::Write;
        let entry = self.name();
        let mut rules = format!("*mangle\n-N {entry}\n-N {CHAIN}\n");
        if lan.sources.is_empty() {
            writeln!(rules, "-A {entry} -j {CHAIN}")?;
        } else {
            for source in lan.sources.iter().filter(|n| family.accepts(n.addr())) {
                writeln!(rules, "-A {entry} -s {source} -j {CHAIN}")?;
            }
        }
        let (host, fake) = match family {
            Family::V4 => ("127.0.0.1", "198.18.0.0/15"),
            Family::V6 => ("::1", "fc00::/18"),
        };
        let target = |proto: &str, filter: &str, port: u16| {
            format!(
                "-A {CHAIN} -p {proto} {filter} -j TPROXY --on-ip {host} --on-port {port} --tproxy-mark {}/0xffffffff\n",
                self.mark()
            )
        };
        let intercept = |rules: &mut String, filter: &str| {
            rules.push_str(&target("tcp", filter, ports[0]));
            if config.udp {
                rules.push_str(&target("udp", filter, ports[1]));
            }
        };
        let selected = config.scope == Scope::Selected;
        if selected {
            // Leave port 53 to the NAT table even when the resolver falls inside a proxy CIDR.
            for protocol in ["tcp", "udp"] {
                rules.push_str(&format!("-A {CHAIN} -p {protocol} --dport 53 -j RETURN\n"));
            }
        }
        for local in lan.local.iter().filter(|n| family.accepts(n.addr())) {
            writeln!(rules, "-A {CHAIN} -d {local} -j RETURN")?;
        }
        // The synthetic IPv6 pool lies inside fc00::/7.
        if selected {
            intercept(&mut rules, &format!("-d {fake}"));
        }
        for private in crate::routing::PRIVATE_NETWORKS {
            if family.accepts(net(private)?.addr()) {
                writeln!(rules, "-A {CHAIN} -d {private} -j RETURN")?;
            }
        }
        if selected {
            for network in networks {
                let network = net(network)?;
                if family.accepts(network.addr()) {
                    intercept(&mut rules, &format!("-d {network}"));
                }
            }
        } else {
            intercept(&mut rules, "");
        }
        rules.push_str("COMMIT\n");
        Ok(rules)
    }
}

fn pair(line: &str, key: &str, value: &str) -> bool {
    line.split_ascii_whitespace()
        .zip(line.split_ascii_whitespace().skip(1))
        .any(|(k, v)| k == key && v == value)
}

fn reserved(line: &str) -> bool {
    line.split_once(':')
        .is_some_and(|(pref, _)| pref.trim() == PRIORITY)
        || pair(line, "lookup", TABLE)
        || pair(line, "table", TABLE)
}

fn chain(family: Family, name: &str) -> Result<Option<String>> {
    table_chain(family, "mangle", name)
}

fn table_chain(family: Family, table: &str, name: &str) -> Result<Option<String>> {
    match family.list(table, name) {
        Ok(text) => Ok(Some(text)),
        Err(e)
            if e.to_string().contains("No chain/target/match by that name")
                || e.to_string().contains("does not exist")
                || e.to_string().contains("No such file or directory") =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

impl Owner {
    // Some routers apply their management UI's SNI restriction in mangle
    // INPUT. TPROXY also delivers forwarded traffic there. Return only this
    // installation's intercepted HTTPS to the caller, preserving INPUT ACLs.
    fn tls_rule(&self, family: Family) -> Option<String> {
        (self.management_tls && matches!(family, Family::V4)).then(|| {
            format!(
                "{MANAGEMENT_TLS} -i {} -p tcp --dport 443 -m mark --mark {}/0xffffffff -j RETURN",
                self.interface,
                self.mark()
            )
        })
    }

    fn policy(&self) -> String {
        format!("pref {PRIORITY} fwmark {} lookup {TABLE}", self.mark())
    }

    fn route(&self) -> String {
        format!("local default dev lo table {TABLE} metric {}", self.marker)
    }

    fn owns_rule(&self, line: &str) -> bool {
        line.split_once(':')
            .is_some_and(|(pref, _)| pref.trim() == PRIORITY)
            && (pair(line, "lookup", TABLE) || pair(line, "table", TABLE))
            && (pair(line, "fwmark", &self.mark())
                || pair(line, "fwmark", &format!("{}/0xffffffff", self.mark())))
    }

    fn owns_route(&self, line: &str) -> bool {
        ["default", "0.0.0.0/0", "::/0"]
            .iter()
            .any(|dest| pair(line, "local", dest))
            && pair(line, "dev", "lo")
            && pair(line, "metric", &self.marker.to_string())
    }

    fn jump(&self) -> String {
        format!("PREROUTING -i {} -j {}", self.interface, self.name())
    }

    fn check(&self, family: Family) -> Result<()> {
        if let Some(rule) = self.tls_rule(family) {
            run(family.tool(), &format!("-t mangle -C {rule}"), None)?;
        }
        let rules = family.ip("rule show")?;
        let table = family.table()?;
        ensure!(
            rules.lines().filter(|l| reserved(l)).count() == 1
                && rules.lines().any(|l| self.owns_rule(l))
                && table.lines().any(|l| self.owns_route(l)),
            "missing policy route"
        );
        let jump = format!("-A {}", self.jump());
        ensure!(
            family
                .show("PREROUTING")?
                .lines()
                .filter(|l| *l == jump)
                .count()
                == 1
                && pair(&family.show(&self.name())?, "-j", CHAIN)
                && pair(&family.show(CHAIN)?, "-j", "TPROXY"),
            "missing intercept chain"
        );
        Ok(())
    }

    fn remove(&self, family: Family) -> Result<()> {
        // The record is written before the first side effect. An interrupted
        // install may own neither stack, only the chains, or a complete setup.
        let jump = format!("-A {}", self.jump());
        // Router extensions can break listing while deletion by exact spec
        // still works. Never leave a live jump just because inspection failed.
        let count = match family.show("PREROUTING") {
            Ok(list) => list.lines().filter(|l| *l == jump).count(),
            Err(err) if busy(&err) => return Err(err),
            Err(_) => 1,
        };
        for _ in 0..count {
            run(
                family.tool(),
                &format!("-t mangle -D {}", self.jump()),
                None,
            )?;
        }
        if let Some(rule) = self.tls_rule(family)
            && family.has_tls_rule(&rule)?
        {
            run(family.tool(), &format!("-t mangle -D {rule}"), None)?;
        }
        let entry = self.name();
        if let Some(dispatch) = chain(family, &entry)? {
            let mut undo = format!("*mangle\n-F {entry}\n-X {entry}\n");
            if pair(&dispatch, "-j", CHAIN) && chain(family, CHAIN)?.is_some() {
                undo.push_str(&format!("-F {CHAIN}\n-X {CHAIN}\n"));
            }
            undo.push_str("COMMIT\n");
            family.restore(&undo, false)?;
        }
        for _ in family
            .ip("rule show")?
            .lines()
            .filter(|l| self.owns_rule(l))
        {
            family.ip(&format!("rule del {}", self.policy()))?;
        }
        if family.table()?.lines().any(|l| self.owns_route(l)) {
            family.ip(&format!("route del {}", self.route()))?;
        }
        Ok(())
    }

    fn available(&self) -> Result<()> {
        for &family in &self.families {
            self.check_dns_available(family)?;
            ensure!(
                !family.ip("rule show")?.lines().any(reserved)
                    && family.table()?.trim().is_empty()
                    && chain(family, CHAIN)?.is_none()
                    && chain(family, &self.name())?.is_none(),
                "intercept chain, route table or priority is occupied"
            );
        }
        Ok(())
    }

    fn activate(
        &self,
        lan: &Lan,
        config: &Intercept,
        networks: &[String],
        ports: [u16; 3],
    ) -> Result<()> {
        for &family in &self.families {
            family.restore(&self.plan(family, lan, config, networks, ports)?, false)?;
            family.ip(&format!("route add {}", self.route()))?;
            family.ip(&format!("rule add {}", self.policy()))?;
            if let Some(rule) = self.tls_rule(family) {
                run(family.tool(), &format!("-t mangle -I {rule}"), None)?;
            }
        }
        for &family in &self.families {
            run(
                family.tool(),
                &format!("-t mangle -I {}", self.jump()),
                None,
            )?;
            self.check(family)?;
            self.attach_dns(family, lan)?;
        }
        Ok(())
    }
}

// iptables-nft can install TPROXY even without the legacy /proc target
// lists. Test available families without committing a rule or touching LAN traffic.
pub(super) fn nft_tproxy() -> bool {
    Family::supported().all(|family| {
        run(family.tool(), "--version", None).is_ok_and(|v| v.contains("(nf_tables)"))
            && family
                .restore(
                    "*mangle\n-A PREROUTING -p tcp -j TPROXY --on-port 1\nCOMMIT\n",
                    true,
                )
                .is_ok()
    })
}

// Some legacy kernels ship the raw table as a module without autoloading it.
// Always require the real table before allowing DNS to enable route_localnet.
fn require_ipv4_raw(
    mut iptables: impl FnMut(&str) -> Result<String>,
    load: impl FnOnce(&str),
) -> Result<()> {
    const QUERY: &str = "-t raw -S PREROUTING";
    if let Err(error) = iptables(QUERY) {
        let legacy = iptables("--version")
            .is_ok_and(|v| v.starts_with("iptables ") && !v.contains("(nf_tables)"));
        if !legacy {
            return Err(error);
        }
        load("iptable_raw");
        iptables(QUERY)?;
    }
    Ok(())
}

fn preflight(config: &Intercept) -> Result<Lan> {
    ensure!(
        crate::network::can_administer_network(),
        "CAP_NET_ADMIN is required"
    );
    let addresses = run("ip", "addr show", None)?;
    let lan = Lan::read(config, &addresses)?;
    ensure!(
        Family::supported().any(|family| lan.serves(family)),
        "no supported source family"
    );
    let probe = Owner {
        interface: config.interface.clone(),
        marker: 1,
        management_tls: false,
        dns: config.scope == Scope::Selected,
        restore_localnet: false,
        families: vec![],
    };
    // A cold kernel may reject even --test before the guard loads xt_TPROXY.
    // Validate the front ends now and the full plan again at installation.
    let targets = super::tproxy::available();
    for family in Family::supported() {
        if probe.dns && lan.serves(family) {
            if family == Family::V4 {
                dns::localnet(&probe.interface)?;
                require_ipv4_raw(
                    |args| run(family.tool(), args, None),
                    super::tproxy::load_module,
                )?;
            }
            family.restore(&probe.dns_plan(family, &lan), true)?;
        }
        family.show("PREROUTING")?;
        family.ip("rule show")?;
        if !targets {
            family.restore("*mangle\nCOMMIT\n", true)?;
            continue;
        }
        let rules = probe
            .plan(family, &lan, config, &[], [1, 2, 3])?
            .replace(CHAIN, "PW_TEST_INTERCEPT");
        family.restore(&rules, true)?;
    }
    Ok(lan)
}

pub(super) fn require_free(config: &Intercept) -> Result<()> {
    let lan = preflight(config)?;
    Owner {
        interface: config.interface.clone(),
        marker: 0x4000_0000,
        management_tls: false,
        dns: config.scope == Scope::Selected,
        restore_localnet: false,
        families: Family::supported().filter(|f| lan.serves(*f)).collect(),
    }
    .available()
}

pub(super) fn validate(config: &Intercept) -> Result<()> {
    preflight(config).map(drop)
}

// Rules only live until reboot. On Entware store their recovery records in
// RAM, shared by the guard and the supervisor's independent cleanup process.
// Resolve the installation once, before entering the guard thread.
pub(crate) fn volatile_directory(
    root: &Path,
    directory: &Path,
    create: bool,
) -> Result<std::path::PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let canonical = directory.canonicalize()?;
    let path = root.join(runtime_name(&canonical)?);
    if create
        && let Err(err) = fs::DirBuilder::new().mode(0o700).create(&path)
        && err.kind() != std::io::ErrorKind::AlreadyExists
    {
        return Err(err.into());
    }
    match fs::symlink_metadata(&path) {
        Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => (),
        meta => {
            let meta = meta?;
            ensure!(
                meta.is_dir()
                    && meta.mode() & 0o077 == 0
                    && meta.uid() == fs::metadata("/proc/self")?.uid(),
                "unsafe interception directory"
            );
        }
    }
    Ok(path)
}

pub(super) fn reset(directory: &Path, enabled: bool) -> Result<std::path::PathBuf> {
    if !crate::ENTWARE {
        cleanup(directory)?;
        return Ok(directory.to_owned());
    }
    let runtime = volatile_directory(Path::new("/tmp"), directory, enabled)?;
    cleanup(&runtime)?;
    // Clean records from pre-1.12.3 installations before taking ownership.
    cleanup(directory)?;
    Ok(runtime)
}

fn load(directory: &Path) -> Result<Option<Owner>> {
    let data = match fs::read(directory.join(JOURNAL)) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let owner: Owner = serde_json::from_slice(&data)?;
    interface(&owner.interface)?;
    ensure!(
        !owner.families.is_empty() && (0x4000_0000..0x6000_0000).contains(&owner.marker),
        "invalid intercept ownership record"
    );
    Ok(Some(owner))
}

fn runtime_name(canonical: &Path) -> Result<String> {
    let hash = ring::digest::digest(
        &ring::digest::SHA256,
        canonical.as_os_str().as_encoded_bytes(),
    );
    let id = u128::from_be_bytes(hash.as_ref()[..16].try_into()?);
    Ok(format!("proxywatch-intercept-{id:032x}"))
}

fn refresh(directory: &Path, family: Family) -> bool {
    crate::ENTWARE && fs::remove_dir(directory.join(format!("refresh-{}", family.tool()))).is_ok()
}

fn busy(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<FirewallFailure>()
        .is_some_and(|failure| failure.exit_code == Some(4))
}

// Reinspect the owned rules on each attempt under the cleanup lock. A previous
// attempt may already have detached one jump or an entire table.
fn detach(mut action: impl FnMut() -> Result<()>) -> Result<()> {
    for delay in [50, 100, 200] {
        match action() {
            Err(err) if busy(&err) => std::thread::sleep(std::time::Duration::from_millis(delay)),
            result => return result,
        }
    }
    action()
}

pub(super) fn cleanup_issue(error: &anyhow::Error, trigger: Reason) -> Option<FirewallIssue> {
    let failure = *error.downcast_ref::<FirewallFailure>()?;
    let family = match failure.command {
        FirewallCommand::IptablesRestore | FirewallCommand::Iptables => FirewallFamily::Ipv4,
        FirewallCommand::Ip6tablesRestore | FirewallCommand::Ip6tables => FirewallFamily::Ipv6,
    };
    let rule = match failure.table {
        FirewallTable::Nat => FirewallRule::DnsRedirect,
        FirewallTable::Raw => FirewallRule::LoopbackGuard,
        FirewallTable::Mangle if failure.operation == Some(FirewallOperation::Check) => {
            FirewallRule::ManagementTls
        }
        FirewallTable::Mangle => FirewallRule::Inspection,
    };
    Some(FirewallIssue {
        family,
        rule,
        cleanup_failure: Some(CleanupFailure { trigger, failure }),
        restore_failure: None,
        retry_failure: None,
    })
}

fn remove(directory: &Path) -> Result<()> {
    let Some(owner) = load(directory)? else {
        return Ok(());
    };
    let mut result = Ok(());
    for &family in &owner.families {
        if family == Family::V6 && !super::ipv6() && !Path::new("/proc/net/tcp6").exists() {
            continue;
        }
        // A failure in one stack must never prevent detaching the other.
        result = result.and(detach(|| owner.detach_dns(family)));
        result = result.and(detach(|| owner.remove(family)));
    }
    result?;
    fs::remove_file(directory.join(JOURNAL))?;
    for family in owner.families {
        refresh(directory, family);
    }
    Ok(())
}

fn lock(directory: &Path) -> Result<fs::File> {
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(directory.join("intercept.lock"))?;
    fs2::FileExt::try_lock_exclusive(&lock)?;
    Ok(lock)
}

// Only needed to clean up installations that stopped before 1.12.5.
const PROBE: &str = "intercept-probe.json";

fn probe_name(marker: u32) -> String {
    format!("PW_DNS_{marker:08x}")
}

fn probe_marker(directory: &Path) -> Result<u32> {
    let marker: u32 = serde_json::from_slice(&fs::read(directory.join(PROBE))?)?;
    ensure!(
        (0x4000_0000..0x6000_0000).contains(&marker),
        "invalid probe marker"
    );
    Ok(marker)
}

fn detach_probe(directory: &Path) -> Result<()> {
    let record = directory.join(PROBE);
    if !record.try_exists()? {
        return Ok(());
    }
    let name = probe_name(probe_marker(directory)?);
    if chain(Family::V4, &name)?.is_some() {
        let jump = format!("PREROUTING -i lo -j {name}");
        let mut undo = String::from("*mangle\n");
        if Family::V4
            .show("PREROUTING")?
            .lines()
            .any(|line| line == format!("-A {jump}"))
        {
            undo.push_str(&format!("-D {jump}\n"));
        }
        undo.push_str(&format!("-F {name}\n-X {name}\nCOMMIT\n"));
        Family::V4.restore(&undo, false)?;
    }
    fs::remove_file(record)?;
    Ok(())
}

pub(super) fn cleanup(directory: &Path) -> Result<()> {
    if !directory.join(JOURNAL).try_exists()? && !directory.join(PROBE).try_exists()? {
        return Ok(());
    }
    let _lock = lock(directory)?;
    // Attempt both detachments even if one stack has become unavailable.
    remove(directory).and(detach_probe(directory))
}

fn random_marker() -> Result<u32> {
    let bytes = ring::rand::generate::<[u8; 4]>(&ring::rand::SystemRandom::new())
        .map_err(|_| anyhow::anyhow!("missing firewall entropy"))?
        .expose();
    Ok((u32::from_be_bytes(bytes) & 0x1fff_ffff) | 0x4000_0000)
}

fn save(directory: &Path, name: &str, value: &impl Serialize) -> Result<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(directory)?;
    serde_json::to_writer(&mut tmp, value)?;
    tmp.as_file().sync_all()?;
    tmp.persist(directory.join(name))?;
    Ok(())
}

pub(super) fn install(
    config: &Intercept,
    networks: &[String],
    ports: [u16; 3],
    directory: &Path,
) -> Result<Installed> {
    let _lock = lock(directory)?;
    remove(directory)?;
    ensure!(
        ports[0] != 0
            && (!config.udp || ports[1] != 0)
            && (config.scope != Scope::Selected || ports[2] != 0),
        "invalid intercept port"
    );
    let lan = preflight(config)?;
    let families: Vec<_> = Family::supported().filter(|&f| lan.serves(f)).collect();
    let owner = Owner {
        interface: config.interface.clone(),
        dns: config.scope == Scope::Selected,
        restore_localnet: config.scope == Scope::Selected
            && families.contains(&Family::V4)
            && !dns::localnet(&config.interface)?,
        management_tls: lan.serves(Family::V4)
            && run("iptables", &format!("-t mangle -nL {MANAGEMENT_TLS}"), None).is_ok(),
        marker: marks::choose(&families)?,
        families,
    };
    owner.available()?;
    save(directory, JOURNAL, &owner)?;
    let result = owner
        .activate(&lan, config, networks, ports)
        .and_then(|()| Installed::capture(owner));
    if result.is_err() {
        remove(directory).context("intercept rollback failed")?;
    }
    result
}

#[cfg(test)]
#[path = "../../tests/unit/intercept_firewall.rs"]
mod tests;

#[cfg(test)]
#[path = "../../tests/unit/intercept_raw.rs"]
mod raw_tests;
