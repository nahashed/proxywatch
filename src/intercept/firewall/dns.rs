//! DNS uses ordinary sockets. Conntrack reverses the translation for replies,
//! so the resolver does not retain a transparent socket per client source port.
use super::*;
use std::fmt::Write as _;

fn knob(interface: &str) -> std::path::PathBuf {
    Path::new("/proc/sys/net/ipv4/conf")
        .join(interface)
        .join("route_localnet")
}

pub(super) fn localnet(interface: &str) -> Result<bool> {
    match fs::read_to_string(knob(interface))?.trim() {
        "0" => Ok(false),
        "1" => Ok(true),
        _ => bail!("invalid route_localnet"),
    }
}

impl Owner {
    pub(super) fn dns_tables(
        &self,
        family: Family,
    ) -> impl DoubleEndedIterator<Item = &'static str> {
        ["raw", "nat"]
            .into_iter()
            .filter(move |table| self.dns && (*table == "nat" || family == Family::V4))
    }

    pub(super) fn dns_jump(&self) -> String {
        format!(
            "PREROUTING -i {} -j {}",
            self.interface,
            probe_name(self.marker)
        )
    }

    pub(super) fn dns_plan(&self, family: Family, lan: &Lan) -> String {
        let name = probe_name(self.marker);
        let port = super::super::PORTS[2];
        let target = match family {
            Family::V4 => format!("DNAT --to-destination 127.0.0.1:{port}"),
            Family::V6 => format!("REDIRECT --to-ports {port}"),
        };
        let mut plan = format!("*nat\n-N {name}\n");
        let mut append = |source: &str| {
            for protocol in ["tcp", "udp"] {
                writeln!(
                    plan,
                    "-A {name} {source}-p {protocol} --dport 53 -j {target}"
                )
                .unwrap();
            }
        };
        if lan.sources.is_empty() {
            append("");
        } else {
            for net in lan.sources.iter().filter(|n| family.accepts(n.addr())) {
                append(&format!("-s {net} "));
            }
        }
        writeln!(plan, "-I {}\nCOMMIT", self.dns_jump()).unwrap();
        plan
    }

    pub(super) fn check_dns_available(&self, family: Family) -> Result<()> {
        for table in self.dns_tables(family) {
            ensure!(
                table_chain(family, table, &probe_name(self.marker))?.is_none(),
                "DNS chain occupied"
            );
        }
        Ok(())
    }

    pub(super) fn attach_dns(&self, family: Family, lan: &Lan) -> Result<()> {
        if !self.dns {
            return Ok(());
        }
        if family == Family::V4 {
            // Never enable routing to loopback until forged loopback sources
            // and destinations are blocked *before* destination translation.
            let name = probe_name(self.marker);
            family.restore(&format!("*raw\n-N {name}\n-A {name} -s 127.0.0.0/8 -j DROP\n-A {name} -d 127.0.0.0/8 -j DROP\n-I {}\nCOMMIT\n", self.dns_jump()),false)?;
            if self.restore_localnet {
                fs::write(knob(&self.interface), "1\n")?;
            }
            ensure!(localnet(&self.interface)?, "route_localnet not enabled");
        }
        family.restore(&self.dns_plan(family, lan), false)
    }

    pub(super) fn detach_dns(&self, family: Family) -> Result<()> {
        if !self.dns {
            return Ok(());
        }
        // Undo NAT before disabling loopback routing. Keep the raw guards
        // until the original route_localnet setting is restored.
        for table in self.dns_tables(family).rev() {
            if table == "raw" && self.restore_localnet {
                let path = knob(&self.interface);
                if path.try_exists()? {
                    fs::write(path, "0\n")?;
                }
            }
            let name = probe_name(self.marker);
            let jump = self.dns_jump();
            if table_chain(family, table, &name)?.is_some() {
                let mut undo = format!("*{table}\n");
                for _ in family
                    .list(table, "PREROUTING")?
                    .lines()
                    .filter(|s| *s == format!("-A {jump}"))
                {
                    writeln!(undo, "-D {jump}")?;
                }
                writeln!(undo, "-F {name}\n-X {name}\nCOMMIT")?;
                family.restore(&undo, false)?;
            }
        }
        Ok(())
    }
}
