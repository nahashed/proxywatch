//! Inspect configured matches without starting Xray or making network requests.
use super::{DefaultRoute, Service};
use crate::{
    geo::GeoFile,
    single::balance::Mode,
    storage::{Settings, State},
};
use serde::{Serialize, Serializer, ser::Error};
use std::{io, path::Path};

#[derive(Default)]
pub(crate) struct Files {
    site: Option<GeoFile>,
    ip: Option<GeoFile>,
}

impl Files {
    pub(crate) fn open(directory: Option<&str>, settings: &Settings) -> Self {
        let open = |kind: &str| {
            let dir = directory.map(Path::new).filter(|dir| dir.is_absolute())?;
            let rules = &settings.routing;
            let needed = rules
                .block
                .iter()
                .chain(&rules.proxy)
                .chain(&rules.direct)
                .chain(
                    settings
                        .services
                        .iter()
                        .filter(|s| s.own_route)
                        .flat_map(|s| &s.domains),
                )
                .any(|rule| rule.split_once(':').is_some_and(|(k, _)| k == kind));
            if !needed {
                return None;
            }
            GeoFile::open(&dir.join(format!("{kind}.dat"))).ok()
        };
        Self {
            site: open("geosite"),
            ip: open("geoip"),
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Route<'a> {
    pub kind: &'static str,
    pub service: Option<&'a str>,
    pub listen: Option<super::ServiceListen>,
    pub policy: &'static str,
    pub destination: &'static str,
    pub node: Option<&'a str>,
    pub entries: Vec<Entry<'a>>,
}

#[derive(Serialize)]
pub(crate) struct Entry<'a> {
    pub rule: &'a str,
    pub count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<Expansion<'a>>,
}

pub(crate) struct Expansion<'a> {
    file: &'a GeoFile,
    rule: &'a str,
}

impl Expansion<'_> {
    pub fn iter(&self) -> io::Result<impl Iterator<Item = io::Result<String>> + '_> {
        self.file.members(self.rule)
    }
}

impl Serialize for Expansion<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = serializer.serialize_seq(None)?;
        for member in self.iter().map_err(S::Error::custom)? {
            seq.serialize_element(&member.map_err(S::Error::custom)?)?;
        }
        seq.end()
    }
}

impl<'a> Entry<'a> {
    fn new(rule: &'a str, files: &'a Files, expand: bool) -> Self {
        let file = match rule.split_once(':') {
            Some(("geosite", _)) => files.site.as_ref(),
            Some(("geoip", _)) => files.ip.as_ref(),
            _ => None,
        };
        let count = file.and_then(|file| {
            file.members(rule)
                .ok()?
                .try_fold(0, |n, member| member.map(|_| n + 1))
                .ok()
        });
        let members = file
            .filter(|_| expand && count.is_some())
            .map(|file| Expansion { file, rule });
        Self {
            rule,
            count,
            members,
        }
    }
}

pub(crate) fn routes<'a>(
    settings: &'a Settings,
    state: &'a State,
    running: bool,
    files: &'a Files,
    expand: bool,
) -> Vec<Route<'a>> {
    let status = crate::stop::snapshot_status(&state.status, running);
    let main = if state.main_direct {
        ("direct", None)
    } else if let Some(node) = state.active.as_deref() {
        if settings.balance.mode != Mode::Off && !state.paused && settings.fixed_node.is_none() {
            ("balanced", None)
        } else {
            ("node", Some(node))
        }
    } else {
        ("unavailable", None)
    };
    let mut routes = Vec::new();
    let mut push = |kind, service: Option<&'a Service>, policy, current, rules: &'a [String]| {
        let (destination, node) = match status {
            "stopped" | "unknown" => ("stopped", None),
            _ if state.active.is_none() && !state.main_direct && policy != "block" => {
                ("unavailable", None)
            }
            _ => current,
        };
        routes.push(Route {
            kind,
            service: service.map(|s| s.name.as_str()),
            listen: service.and_then(|s| s.listen),
            policy,
            destination,
            node,
            entries: rules
                .iter()
                .map(|rule| Entry::new(rule, files, expand))
                .collect(),
        });
    };
    let routing = &settings.routing;
    if !routing.block.is_empty() {
        push("block", None, "block", ("block", None), &routing.block);
    }
    for service in settings.services.iter().filter(|s| s.own_route) {
        let current = match state.services.get(&service.name) {
            Some(s) if s.direct_bypass => ("direct_bypass", None),
            Some(s) if s.direct => ("direct", None),
            Some(s) if s.active.is_some() => ("node", s.active.as_deref()),
            _ => ("unavailable", None),
        };
        push(
            "service",
            Some(service),
            "service",
            current,
            &service.domains,
        );
    }
    if !routing.proxy.is_empty() {
        push("proxy", None, "proxy", main, &routing.proxy);
    }
    if !routing.direct.is_empty() {
        push("direct", None, "direct", ("direct", None), &routing.direct);
    }
    match routing.default {
        DefaultRoute::Proxy => push("default", None, "proxy", main, &[]),
        DefaultRoute::Direct => push("default", None, "direct", ("direct", None), &[]),
    }
    routes
}
