use super::{Single, plan::Registry};
use crate::{routing, storage::Settings};
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Dispatch {
    rules: Vec<Value>,
    allow_direct: bool,
    tun: bool,
    balancers: Vec<Value>,
    exits: BTreeMap<String, Value>,
}

pub(super) fn probe_rule(tag: &str) -> Value {
    let inbound = format!("probe-{tag}");
    json!({"type":"field","ruleTag":inbound,"inboundTag":[inbound],"outboundTag":tag})
}

impl Dispatch {
    pub fn prepare(settings: &Settings, previous: &Self) -> Result<Self> {
        let mut tags = Vec::new();
        let mut rules = Vec::new();
        let mut exits = Vec::new();
        for (name, enabled) in [
            ("http", settings.http_port.is_some()),
            ("socks", settings.socks_port.is_some()),
            ("mixed", settings.mixed_port.is_some()),
        ] {
            if !enabled {
                continue;
            }
            tags.push(name.to_owned());
            if settings.sniffing {
                // Inspect only IP destinations. A conflicting Host or SNI must
                // never replace a client-supplied domain in the block rules.
                // A distinct tag on the second pass prevents recursion.
                let tag = format!("sniff-{name}");
                rules.push(json!({
                    "type":"field","inboundTag":[name],"network":"tcp",
                    "ip":["0.0.0.0/0","::/0"],"outboundTag":tag
                }));
                exits.push(json!({
                    "tag":tag, "protocol":"loopback",
                    "settings":{"inboundTag":tag, "sniffing":{
                        "enabled":true, "destOverride":["http","tls"], "routeOnly":true
                    }}
                }));
                tags.push(tag);
            }
        }
        if settings.tun.is_some() {
            tags.push("tun".to_owned());
        }
        if let Some(intercept) = &settings.intercept {
            crate::intercept::xray::dispatch(intercept, &mut tags, &mut rules, &mut exits);
        }
        let balancers = routing::configure(settings, &tags, &mut rules, &mut exits)?;
        if settings.direct_bypass.is_some() {
            rules.push(probe_rule("direct-dpi"));
        }
        let mut prepared = Self {
            rules,
            allow_direct: settings.allow_direct,
            tun: settings.tun.is_some(),
            balancers,
            exits: BTreeMap::new(),
        };
        // Direct exits also enforce private IP restrictions. When explicit IP
        // exceptions change, install the replacement under an unused tag before
        // switching any rules. The old exit stays intact until the commit.
        for mut exit in exits {
            let name = exit["tag"].as_str().unwrap().to_owned();
            if let Some(old) = previous.exits.get(&name) {
                exit["tag"] = old["tag"].clone();
                if &exit != old {
                    exit["tag"] = if old["tag"] == name {
                        json!(format!("{name}-alt"))
                    } else {
                        json!(name)
                    };
                }
            }
            if exit["tag"] != name {
                for rule in &mut prepared.rules {
                    if rule["outboundTag"] == name {
                        rule["outboundTag"] = exit["tag"].clone();
                    }
                }
            }
            prepared.exits.insert(name, exit);
        }
        Ok(prepared)
    }

    pub fn tag(&self, name: &str) -> String {
        self.exits[name]["tag"].as_str().unwrap().to_owned()
    }

    pub fn routing(&self, registry: &Registry) -> Value {
        let mut rules = self.rules.clone();
        rules.extend(registry.keys().map(|tag| probe_rule(tag)));
        json!({"domainStrategy":"AsIs","balancers":self.balancers,"rules":rules})
    }

    pub fn added<'a>(&'a self, old: &'a Self) -> impl Iterator<Item = &'a Value> {
        self.exits
            .iter()
            .filter_map(|(name, exit)| (old.exits.get(name) != Some(exit)).then_some(exit))
    }
}

impl Single {
    pub(super) fn replace_rules(&self, routing: &Value) -> Result<()> {
        // Compiling a full geosite table can exceed Xray's default three
        // seconds on a router. Use the same bound when restoring old rules.
        let args: &[&str] = if crate::ENTWARE {
            &["-timeout", "10"]
        } else {
            &[]
        };
        self.api
            .call("adrules", args, Some(&json!({"routing":routing})))?;
        Ok(())
    }

    pub(super) fn select_main(&self, tag: String) -> Result<()> {
        // The main balancer also serves TUN. When entering fallback, install
        // the TUN block before overriding the balancer. Reverse this atomically
        // on recovery, with block-only defaults while restoring overrides.
        if self.dispatch.tun && self.dispatch.allow_direct {
            let direct = self.dispatch.tag("direct");
            let mut selected = self.selected.lock().unwrap();
            if (tag == direct) != (selected.get("main") == Some(&direct)) {
                selected.insert("main".into(), tag);
                drop(selected);
                return self.restore_rules();
            }
        }
        self.override_route("main", tag)
    }

    pub(super) fn select_direct(&mut self) -> Result<()> {
        anyhow::ensure!(
            self.dispatch.allow_direct,
            crate::runtime_text::message!(direct_requires_checks)
        );
        let direct = self.dispatch.tag("direct");
        // Block stale node routes on entry only. Later rounds must preserve
        // each service's independently verified direct exit.
        if self.selected.get_mut().unwrap().get("main") != Some(&direct) {
            for &index in self.services.keys() {
                self.select_service(index, None, false, false)?;
            }
        }
        self.balanced = None;
        self.select_main(direct)
    }

    pub(super) fn restore_rules(&self) -> Result<()> {
        let mut routing = self.dispatch.routing(&self.registry);
        if self.dispatch.tun
            && self.dispatch.allow_direct
            && self.selected.lock().unwrap().get("main") == Some(&self.dispatch.tag("direct"))
        {
            routing["rules"].as_array_mut().unwrap().insert(
                0,
                json!({"type":"field","inboundTag":["tun"],"outboundTag":"block"}),
            );
        }
        if let Some(pool) = &self.balanced {
            pool.apply(&mut routing)?;
        }
        self.replace_rules(&routing)?;
        self.restore_overrides()
    }

    pub(super) fn restore_overrides(&self) -> Result<()> {
        for (name, tag) in self.selected.lock().unwrap().iter() {
            self.api.call("bo", &["-b", name, tag], None)?;
        }
        Ok(())
    }
}
