use super::{Single, plan::Registry};
use crate::{routing, storage::Settings};
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Dispatch {
    rules: Vec<Value>,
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
        for (name, enabled) in [
            ("http", settings.http_port.is_some()),
            ("socks", settings.socks_port.is_some()),
            ("mixed", settings.mixed_port.is_some()),
            ("tun", settings.tun.is_some()),
        ] {
            if enabled {
                tags.push(name.to_owned());
            }
        }
        let mut rules = Vec::new();
        let mut exits = Vec::new();
        let balancers = routing::configure(settings, &tags, &mut rules, &mut exits)?;
        if settings.direct_bypass.is_some() {
            rules.push(probe_rule("direct-dpi"));
        }
        let mut prepared = Self {
            rules,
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
        self.api
            .call("adrules", &[], Some(&json!({"routing":routing})))?;
        Ok(())
    }

    pub(super) fn restore_rules(&self) -> Result<()> {
        let mut routing = self.dispatch.routing(&self.registry);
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
