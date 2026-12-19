//! Keep the interception mark outside the packet marks used by system rules.
use super::{CHAIN, Family, MANAGEMENT_TLS, Owner, pair, random_marker, run};
use anyhow::{Context, Result, bail, ensure};

#[derive(Clone, Copy)]
struct Mark {
    value: u32,
    mask: u32,
}

impl Mark {
    fn parse(token: &str) -> Result<Self> {
        fn number(token: &str) -> Result<u32> {
            let hex = token
                .strip_prefix("0x")
                .or_else(|| token.strip_prefix("0X"));
            Ok(match hex {
                Some(hex) => u32::from_str_radix(hex, 16)?,
                None => token.parse()?,
            })
        }
        let token = token.trim_start_matches('!');
        let (value, mask) = token.split_once('/').unwrap_or((token, "0xffffffff"));
        Ok(Self {
            value: number(value)?,
            mask: number(mask)?,
        })
    }

    fn matches(self, marker: u32) -> bool {
        (self.value ^ marker) & self.mask == 0
    }
}

fn policy(used: &mut Vec<Mark>, rules: &str, owner: Option<&Owner>) -> Result<()> {
    for rule in rules.lines() {
        if owner.is_some_and(|o| o.owns_rule(rule)) {
            continue;
        }
        let mut fields = rule.split_ascii_whitespace();
        if fields.any(|field| field == "fwmark") {
            used.push(Mark::parse(fields.next().context("missing fwmark")?)?);
        }
    }
    Ok(())
}

fn mangle(used: &mut Vec<Mark>, rules: &str, family: Family, owner: Option<&Owner>) -> Result<()> {
    let mut chain = "";
    for rule in rules.lines() {
        let fields: Vec<_> = rule.split_ascii_whitespace().collect();
        // -S names each chain inline. In -nvL the chain is a section heading.
        match fields.as_slice() {
            ["Chain", name, ..] => {
                chain = name;
                continue;
            }
            ["-A", name, ..] => chain = name,
            _ => {}
        }
        if rule.contains("unknown target data")
            && matches!(fields.get(2), Some(&("MARK" | "CONNMARK" | "TPROXY")))
            || rule.contains("UNKNOWN match `mark'")
            || rule.contains("UNKNOWN match `connmark'")
        {
            bail!("cannot inspect a standard packet mark in mangle");
        }
        let tproxy = fields.contains(&"TPROXY");
        for (i, &field) in fields.iter().enumerate() {
            let prev = i.checked_sub(1).map(|p| fields[p]).unwrap_or("");
            let op = match field {
                "--mark" | "--set-mark" | "--set-xmark" | "--tproxy-mark" => field,
                "--and-mark" | "--or-mark" | "--xor-mark" => field,
                "match" if matches!(prev, "mark" | "connmark") => field,
                "set" | "xset" | "and" | "or" | "xor" if matches!(prev, "MARK" | "CONNMARK") => {
                    field
                }
                "mark" if tproxy && prev != "-m" && fields.get(i + 1) != Some(&"match") => "tproxy",
                _ => continue,
            };
            let token = fields[i + 1..]
                .iter()
                .find(|&&f| f != "!")
                .context("missing mangle mark")?;
            let mut mark = Mark::parse(token).context("invalid mangle mark")?;
            match op {
                "--and-mark" | "and" => {
                    mark.mask = !mark.value;
                    mark.value = 0;
                }
                "--or-mark" | "or" | "--xor-mark" | "xor" => mark.mask = mark.value,
                "--set-xmark" | "--set-mark" | "xset" | "set" => mark.mask |= mark.value,
                _ => {}
            }
            // A TPROXY target without an explicit mark is printed as 0x0/0x0.
            if mark.mask == 0 && mark.value == 0 && !matches!(op, "--mark" | "match") {
                continue;
            }
            if let Some(owner) = owner
                && mark.mask == u32::MAX
                && mark.value == owner.marker
                && ((chain == CHAIN && tproxy && matches!(op, "tproxy" | "--tproxy-mark"))
                    || (chain == MANAGEMENT_TLS
                        && owner.tls_rule(family).is_some()
                        && matches!(op, "--mark" | "match")
                        && fields.contains(&"RETURN")
                        && (pair(rule, "-i", &owner.interface)
                            || fields.get(5) == Some(&owner.interface.as_str()))
                        && (pair(rule, "--dport", "443") || fields.contains(&"dpt:443"))))
            {
                continue;
            }
            used.push(mark);
        }
    }
    Ok(())
}

fn occupied(families: &[Family], owner: Option<&Owner>) -> Result<Vec<Mark>> {
    let mut used = Vec::new();
    for &family in families {
        policy(&mut used, &family.ip("rule show")?, owner)?;
        // A system extension may lack its userspace library. Numeric listings
        // still expose standard MARK matches and targets in the other rules.
        let rules = run(family.tool(), "-t mangle -S", None)
            .or_else(|_| run(family.tool(), "-t mangle -nvL", None))?;
        mangle(&mut used, &rules, family, owner)?;
    }
    Ok(used)
}

pub(super) fn choose(families: &[Family]) -> Result<u32> {
    select(&occupied(families, None)?)
}

fn select(used: &[Mark]) -> Result<u32> {
    for _ in 0..128 {
        let mut marker = random_marker()?;
        // Satisfy single-bit masks directly, keeping the reserved high bits.
        for mark in used {
            if mark.mask.is_power_of_two() && mark.mask < 0x2000_0000 && mark.matches(marker) {
                marker ^= mark.mask;
            }
        }
        if !used.iter().any(|m| m.matches(marker)) {
            return Ok(marker);
        }
    }
    bail!("no free interception mark found")
}

pub(super) fn verify(owner: &Owner) -> Result<()> {
    let used = occupied(&owner.families, Some(owner))?;
    ensure!(
        !used.iter().any(|m| m.matches(owner.marker)),
        "interception mark {} conflicts with a system rule",
        owner.mark()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn owner() -> Owner {
        Owner {
            interface: "br0".into(),
            dns: true,
            restore_localnet: false,
            marker: 0x4123_abcd,
            management_tls: true,
            families: vec![Family::V4, Family::V6],
        }
    }

    #[test]
    fn selection_respects_masks_across_families_and_fails_if_range_is_reserved() {
        let mut used = Vec::new();
        policy(&mut used, "10: from all fwmark 1/1 lookup 100", None).unwrap();
        mangle(
            &mut used,
            "-A INPUT -j MARK --set-xmark 0x2/0x2",
            Family::V4,
            None,
        )
        .unwrap();
        mangle(
            &mut used,
            "-A INPUT -m mark --mark 0/4 -j RETURN",
            Family::V6,
            None,
        )
        .unwrap();
        assert_eq!(select(&used).unwrap() & 7, 4);
        policy(
            &mut used,
            "20: from all fwmark 0x40000000/0xe0000000 lookup 200",
            None,
        )
        .unwrap();
        assert!(select(&used).is_err());
    }

    #[test]
    fn repair_excludes_own_targets_and_policy_but_detects_foreign_reuse() {
        let owner = owner();
        let mut used = Vec::new();
        policy(
            &mut used,
            "19191: from all fwmark 0x4123abcd lookup 192",
            Some(&owner),
        )
        .unwrap();
        let rules = format!(
            "-A {CHAIN} -p tcp -j TPROXY --on-port 42 --tproxy-mark 0x4123abcd/0xffffffff\n-A {}",
            owner.tls_rule(Family::V4).unwrap()
        );
        mangle(&mut used, &rules, Family::V4, Some(&owner)).unwrap();
        assert!(used.is_empty());
        mangle(
            &mut used,
            &rules.replace("br0", "br1"),
            Family::V4,
            Some(&owner),
        )
        .unwrap();
        policy(
            &mut used,
            "99: from all fwmark 0x4123abcd lookup 200",
            Some(&owner),
        )
        .unwrap();
        assert_eq!(used.len(), 2);
        assert!(used.iter().all(|m| m.matches(owner.marker)));
    }

    #[test]
    fn unreadable_standard_marks_block_activation() {
        for rule in [
            "0 0 MARK all -- * * 0.0.0.0/0 0.0.0.0/0 [8 bytes of unknown target data]",
            "0 0 DROP all -- * * 0.0.0.0/0 0.0.0.0/0 UNKNOWN match `mark'",
            "-A INPUT -m mark --mark 0xNOTANUMBER -j RETURN",
        ] {
            assert!(mangle(&mut vec![], rule, Family::V4, None).is_err());
        }
    }

    #[test]
    fn numeric_fallback_preserves_masks_and_ignores_unrelated_extensions() {
        let owner = owner();
        let rules = format!(
            "Chain {CHAIN} (1 references)
0 0 TPROXY tcp -- * * 0.0.0.0/0 0.0.0.0/0 TPROXY redirect 127.0.0.1:42 mark 0x4123abcd/0xffffffff
Chain {MANAGEMENT_TLS} (1 references)
0 0 RETURN tcp -- br0 * 0.0.0.0/0 0.0.0.0/0 tcp dpt:443 mark match 0x4123abcd
Chain OTHER (1 references)
0 0 CUSTOMMARK all -- * * 0.0.0.0/0 0.0.0.0/0 [8 bytes of unknown target data]
0 0 TPROXY tcp -- * * 0.0.0.0/0 0.0.0.0/0 TPROXY redirect 127.0.0.1:43 mark 0x0/0x0
0 0 MARK all -- * * 0.0.0.0/0 0.0.0.0/0 MARK xset 0xcd/0xff
0 0 ACCEPT tcp -- * * 0.0.0.0/0 0.0.0.0/0 mark match 0xab00/0xff00"
        );
        let mut used = Vec::new();
        mangle(&mut used, &rules, Family::V4, Some(&owner)).unwrap();
        assert_eq!(used.len(), 2);
        assert!(used.iter().all(|m| m.matches(owner.marker)));
        assert!(used.iter().all(|m| !m.matches(0x4123_0000)));
    }
}
