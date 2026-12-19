use super::*;

#[test]
fn cold_legacy_gateway_requires_a_working_raw_table_after_loading() {
    for ready in [true, false] {
        let mut calls = vec![];
        let mut loaded = false;
        let result = require_ipv4_raw(
            |args| {
                calls.push(args.to_owned());
                match args {
                    "--version" => Ok("iptables v1.4.21".into()),
                    "-t raw -S PREROUTING" if calls.len() == 3 && ready => Ok(String::new()),
                    "-t raw -S PREROUTING" => bail!("raw table unavailable"),
                    _ => panic!("unexpected command {args}"),
                }
            },
            |name| {
                assert_eq!(name, "iptable_raw");
                loaded = true;
            },
        );
        assert!(loaded);
        assert_eq!(
            calls,
            ["-t raw -S PREROUTING", "--version", "-t raw -S PREROUTING"]
        );
        assert_eq!(result.is_ok(), ready);
    }
}

#[test]
fn healthy_and_nft_gateways_never_load_the_legacy_raw_module() {
    for ready in [true, false] {
        let result = require_ipv4_raw(
            |args| match args {
                "-t raw -S PREROUTING" if ready => Ok(String::new()),
                "-t raw -S PREROUTING" => bail!("raw table unavailable"),
                "--version" if !ready => Ok("iptables v1.8.11 (nf_tables)".into()),
                _ => panic!("unexpected command {args}"),
            },
            |_| panic!("unexpected module load"),
        );
        assert_eq!(result.is_ok(), ready);
    }
}
