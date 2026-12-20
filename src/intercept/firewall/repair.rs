//! Reconcile only this installation's rules. Keep the kernel's normalized
//! spelling in memory so checking a partial rewrite needs no flash reads.
use super::*;
use crate::intercept::{FirewallFamily, FirewallIssue, FirewallRule as Rule};

pub(in crate::intercept) struct Installed {
    owner: Owner,
    stacks: Vec<Stack>,
}

struct Stack {
    family: Family,
    entry: String,
    targets: String,
    dns: Vec<(&'static str, String)>,
}

#[derive(Default)]
struct Patch {
    rules: String,
    extra: Vec<String>,
    policy: bool,
    route: bool,
    missing: Vec<Rule>,
}

fn entries(list: &str) -> impl Iterator<Item = &str> {
    list.lines().filter(|s| s.starts_with("-A "))
}

impl Patch {
    // A surviving chain must be an ordered subset. Never flush a chain to
    // repair it or replay unrecognized rules from the current table.
    fn chain(
        &mut self,
        name: &str,
        expected: &str,
        actual: Option<&str>,
        absent: Rule,
        partial: Rule,
    ) -> Result<()> {
        if actual == Some(expected) {
            return Ok(());
        }
        let mut lost = None;
        if actual.is_none() {
            self.rules.push_str(&format!("-N {name}\n"));
        }
        let mut remaining = entries(actual.unwrap_or_default()).peekable();
        let prefix = format!("-A {name} ");
        for (i, line) in entries(expected).enumerate() {
            if remaining.next_if_eq(&line).is_none() {
                lost.get_or_insert(
                    if partial == Rule::TproxyTarget && pair(line, "-j", "RETURN") {
                        Rule::Bypass
                    } else {
                        partial
                    },
                );
                let spec = line.strip_prefix(&prefix).context("unexpected chain")?;
                if remaining.peek().is_none() {
                    self.rules.push_str(&format!("{line}\n"));
                } else {
                    self.rules
                        .push_str(&format!("-I {name} {} {spec}\n", i + 1));
                }
            }
        }
        ensure!(remaining.next().is_none(), "unowned or duplicate rule");
        if actual.is_none() {
            self.missing.push(absent);
        } else if let Some(rule) = lost {
            self.missing.push(rule);
        }
        Ok(())
    }

    fn insert(&mut self, spec: &str, rule: Rule) {
        self.rules.push_str(&format!("-I {spec}\n"));
        self.missing.push(rule);
    }

    fn jump(&mut self, list: &str, spec: &str, rule: Rule) -> Result<()> {
        let line = format!("-A {spec}");
        match entries(list).filter(|l| *l == line).count() {
            0 => self.insert(spec, rule),
            1 => (),
            _ => bail!("duplicate jump"),
        }
        Ok(())
    }

    fn apply(&self, owner: &Owner, family: Family) -> Result<()> {
        if self.route {
            family.ip(&format!("route add {}", owner.route()))?;
        }
        if self.policy {
            family.ip(&format!("rule add {}", owner.policy()))?;
        }
        for transaction in &self.extra {
            family.restore(transaction, false)?;
        }
        if !self.rules.is_empty() {
            family.restore(&format!("*mangle\n{}COMMIT\n", self.rules), false)?;
        }
        Ok(())
    }
}

impl Stack {
    fn issue(&self, rule: Rule) -> FirewallIssue {
        FirewallIssue {
            family: match self.family {
                Family::V4 => FirewallFamily::Ipv4,
                Family::V6 => FirewallFamily::Ipv6,
            },
            rule,
            restore_failure: None,
            retry_failure: None,
        }
    }

    fn inspect(&self, owner: &Owner) -> Result<Patch> {
        let f = self.family;
        let mut patch = Patch::default();
        let policies = f.ip("rule show")?;
        let mut reserved = policies.lines().filter(|l| reserved(l));
        if let Some(line) = reserved.next() {
            ensure!(
                owner.owns_rule(line) && reserved.next().is_none(),
                "foreign policy"
            );
        } else {
            patch.policy = true;
            patch.missing.push(Rule::PolicyRule);
        }
        let routes = f.table()?;
        if !routes.lines().any(|l| owner.owns_route(l)) {
            ensure!(routes.trim().is_empty(), "foreign route");
            patch.route = true;
            patch.missing.push(Rule::LocalRoute);
        }
        let entry = owner.name();
        let jumps = f.show("PREROUTING")?;
        patch.chain(
            CHAIN,
            &self.targets,
            chain(f, CHAIN)?.as_deref(),
            Rule::InterceptChain,
            Rule::TproxyTarget,
        )?;
        patch.chain(
            &entry,
            &self.entry,
            chain(f, &entry)?.as_deref(),
            Rule::SourceChain,
            Rule::SourceRule,
        )?;
        if owner.dns && f == Family::V4 {
            ensure!(dns::localnet(&owner.interface)?, "route_localnet disabled");
        }
        for (table, expected) in &self.dns {
            let name = probe_name(owner.marker);
            let mut change = Patch::default();
            let rule = if *table == "raw" {
                Rule::LoopbackGuard
            } else {
                Rule::DnsRedirect
            };
            change.chain(
                &name,
                expected,
                table_chain(f, table, &name)?.as_deref(),
                rule,
                rule,
            )?;
            change.jump(&f.list(table, "PREROUTING")?, &owner.dns_jump(), rule)?;
            if !change.rules.is_empty() {
                patch
                    .extra
                    .push(format!("*{table}\n{}COMMIT\n", change.rules));
                patch.missing.push(rule);
            }
        }
        if let Some(rule) = owner.tls_rule(f)
            && let Err(err) = run(f.tool(), &format!("-t mangle -C {rule}"), None)
        {
            let msg = err.to_string();
            ensure!(
                msg.contains("Bad rule")
                    || msg.contains("does a matching rule exist")
                    || msg.contains("No chain/target/match")
                    || msg.contains("No such file"),
                "{err}"
            );
            patch.insert(&rule, Rule::ManagementTls);
        }
        patch.jump(&jumps, &owner.jump(), Rule::LanJump)?;
        Ok(patch)
    }
}

impl Installed {
    pub(super) fn capture(owner: Owner) -> Result<Self> {
        let mut stacks = Vec::new();
        for &family in &owner.families {
            let mut dns = Vec::new();
            for table in owner.dns_tables(family) {
                let name = probe_name(owner.marker);
                let list = family.list(table, &name)?;
                ensure!(
                    entries(&list).count() >= 2
                        && family
                            .list(table, "PREROUTING")?
                            .lines()
                            .any(|s| s == format!("-A {}", owner.dns_jump())),
                    "missing DNS rules"
                );
                dns.push((table, list));
            }
            let entry = family.show(&owner.name())?;
            let targets = family.show(CHAIN)?;
            ensure!(
                pair(&entry, "-j", CHAIN) && pair(&targets, "-j", "TPROXY"),
                "missing intercept chain"
            );
            stacks.push(Stack {
                family,
                entry,
                targets,
                dns,
            });
        }
        Ok(Self { owner, stacks })
    }

    fn repair_once(
        &self,
        dir: &Path,
        stack: &Stack,
        missing: &mut Vec<Rule>,
    ) -> Result<(), FirewallIssue> {
        // Re-read under the cleanup lock. An earlier transaction may have
        // succeeded even if a later one failed, so never replay a stale patch.
        let ownership = stack.issue(Rule::Ownership);
        let inspection = stack.issue(Rule::Inspection);
        let _lock = lock(dir).map_err(|_| ownership)?;
        if load(dir).ok().flatten().as_ref() != Some(&self.owner) {
            return Err(ownership);
        }
        let patch = stack.inspect(&self.owner).map_err(|_| inspection)?;
        marks::verify(&self.owner).map_err(|_| stack.issue(Rule::MarkConflict))?;
        let Some(&first) = patch.missing.first() else {
            return Ok(());
        };
        for &rule in &patch.missing {
            if !missing.contains(&rule) {
                missing.push(rule);
            }
        }
        patch
            .apply(&self.owner, stack.family)
            .map_err(|err| FirewallIssue {
                restore_failure: err.downcast_ref::<RestoreFailure>().copied(),
                ..stack.issue(first)
            })?;
        if let Some(&rule) = stack
            .inspect(&self.owner)
            .map_err(|_| inspection)?
            .missing
            .first()
        {
            return Err(stack.issue(rule));
        }
        Ok(())
    }

    pub(in crate::intercept) fn reconcile(
        &self,
        dir: &Path,
        all: bool,
    ) -> Result<Vec<FirewallIssue>, FirewallIssue> {
        let mut repaired = Vec::new();
        let mut verified = false;
        for stack in &self.stacks {
            let reload = refresh(dir, stack.family);
            if !reload && !all {
                continue;
            }
            let ownership = stack.issue(Rule::Ownership);
            if load(dir).ok().flatten().as_ref() != Some(&self.owner) {
                return Err(ownership);
            }
            if stack
                .inspect(&self.owner)
                .is_ok_and(|p| p.missing.is_empty())
            {
                if reload && !verified {
                    marks::verify(&self.owner).map_err(|_| stack.issue(Rule::MarkConflict))?;
                    verified = true;
                }
                continue;
            }
            let mut missing = Vec::new();
            let mut failure = None;
            if let Err(issue) = self.repair_once(dir, stack, &mut missing) {
                let Some(first) = issue.restore_failure.filter(|f| f.exit_code == Some(4)) else {
                    return Err(issue);
                };
                // Back off once for a temporary resource error. Do not hold
                // the cleanup lock or relax any of the ownership checks.
                std::thread::sleep(std::time::Duration::from_millis(150));
                self.repair_once(dir, stack, &mut missing)
                    .map_err(|retry| FirewallIssue {
                        restore_failure: Some(first),
                        retry_failure: retry.restore_failure,
                        ..retry
                    })?;
                failure = Some(first);
            }
            repaired.extend(missing.into_iter().map(|rule| FirewallIssue {
                restore_failure: failure,
                ..stack.issue(rule)
            }));
        }
        Ok(repaired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_rules_are_inserted_in_order_without_expanding_sources() -> Result<()> {
        let desired = "-N E\n-A E -s 10.0.0.1 -j PW_INTERCEPT\n-A E -s 10.0.0.2 -j PW_INTERCEPT\n";
        let patch = |actual: Option<&str>| -> Result<Patch> {
            let mut p = Patch::default();
            p.chain("E", desired, actual, Rule::SourceChain, Rule::SourceRule)?;
            Ok(p)
        };
        let full = patch(None)?;
        assert_eq!(full.rules, desired);
        assert_eq!(full.missing, [Rule::SourceChain]);
        let partial = patch(Some("-N E\n-A E -s 10.0.0.2 -j PW_INTERCEPT\n"))?;
        assert_eq!(partial.rules, "-I E 1 -s 10.0.0.1 -j PW_INTERCEPT\n");
        assert_eq!(partial.missing, [Rule::SourceRule]);
        assert!(patch(Some(desired))?.rules.is_empty());
        assert!(patch(Some("-A E -j DROP")).is_err());
        assert!(patch(Some(&desired.repeat(2))).is_err());
        Ok(())
    }
}
