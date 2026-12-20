mod alert_text;
mod api;
mod automation;
mod cli_text;
mod config;
mod engine;
#[cfg(target_os = "linux")]
mod entware_ram;
mod geo;
mod handover;
mod i18n;
mod intercept;
mod interface;
mod mcp;
mod monitor;
mod network;
mod node_filter;
mod notifications;
mod profile;
mod relay;
mod routing;
mod runtime_text;
mod server_time;
mod share_link;
mod single;
mod stop;
mod storage;
mod subscription;
mod subscription_hwid;
mod subscription_identity;
#[cfg(test)]
#[path = "../tests/unit/fixtures.rs"]
mod test_fixtures;
mod tun;
mod update;
#[cfg_attr(
    all(target_os = "linux", target_arch = "mips", target_endian = "little"),
    path = "entware_service.rs"
)]
mod user_service;
// Exercise Entware's service validation on native CI runners as well.
#[cfg(all(
    test,
    not(all(target_os = "linux", target_arch = "mips", target_endian = "little"))
))]
#[allow(dead_code)]
mod entware_service;
mod webhooks;
mod xray_binary;
mod xray_listeners;

use anyhow::{Context, Result};
use clap::{ArgAction, CommandFactory, Parser, Subcommand};
use cli_text::text;
use std::{
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    process::ExitCode,
};

const ENTWARE: bool = cfg!(all(
    target_os = "linux",
    target_arch = "mips",
    target_endian = "little"
));

fn template(command: &str) -> String {
    let labels = text();
    let mut help = format!("{{about}}\n\n{}: proxywatch", labels.usage);
    if !command.is_empty() {
        help.push(' ');
        help.push_str(command);
    }
    help.push_str(&format!(" [{}]", labels.options_value));
    match command {
        "" | "help" => help.push_str(&format!(" [{}]", labels.command_value)),
        "configure" => help.push_str(&format!(
            " (--stdin [--merge] | --wireguard <{}>)",
            labels.file_value
        )),
        "routes" => help.push_str(" [--expand] [--json]"),
        "status" => help.push_str(" <--json|--check>"),
        "paths" => help.push_str(" <URL> [--bytes N] [--repeat N] [--direct] [--json]"),
        "select" => help.push_str(&format!(
            " <{}|auto> [--persist] [--keep-sessions | --close-sessions]",
            labels.node_value
        )),
        _ => {}
    }
    help.push_str("\n\n");
    match command {
        "" => help.push_str(&format!("{}:\n{{subcommands}}\n\n", labels.commands)),
        "help" | "select" | "paths" => help.push_str("{positionals}\n\n"),
        _ => {}
    }
    help.push_str(&format!("{}:\n{{options}}", labels.options));
    help
}

const CLI_VERSION: &str = if cfg!(feature = "codemode") {
    env!("CARGO_PKG_VERSION")
} else {
    concat!(env!("CARGO_PKG_VERSION"), " (lite)")
};

#[derive(Parser)]
#[command(version = CLI_VERSION, about = text().about, help_template = template(""),
    disable_help_flag = true, disable_version_flag = true, disable_help_subcommand = true)]
struct Arguments {
    #[arg(long, global = true, value_name = text().directory_value, help = text().directory)]
    directory: Option<PathBuf>,
    #[arg(long, global = true, value_name = text().file_value, help = text().settings_from)]
    settings_from: Option<PathBuf>,
    #[arg(short = 'h', long, global = true, action = ArgAction::Help, help = text().help)]
    help: Option<bool>,
    #[arg(short = 'V', long, action = ArgAction::Version, help = text().version)]
    version: Option<bool>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    #[command(hide = true)]
    ActivateSystemService,
    #[command(about = text().run, help_template = template("run"))]
    Run,
    #[command(about = text().stop, help_template = template("stop"))]
    Stop,
    #[command(about = text().intercept_cleanup, help_template = template("intercept-cleanup"))]
    InterceptCleanup,
    #[command(about = text().tui, help_template = template("tui"))]
    Tui,
    #[command(about = text().configure, help_template = template("configure"))]
    Configure {
        #[arg(long, required_unless_present = "wireguard", help = text().stdin)]
        stdin: bool,
        #[arg(long, value_name = text().file_value, conflicts_with_all = ["stdin", "merge"], help = text().wireguard)]
        wireguard: Option<PathBuf>,
        #[arg(long, help = text().merge)]
        merge: bool,
    },
    #[command(about = text().status, help_template = template("status"))]
    Status {
        #[arg(long, required_unless_present = "check", help = text().json)]
        json: bool,
        #[arg(long, help = text().check)]
        check: bool,
    },
    #[command(about = text().select, help_template = template("select"))]
    Select {
        #[arg(value_name = text().node_value, help = text().node)]
        node: String,
        #[arg(long, help = text().persist)]
        persist: bool,
        #[arg(long, conflicts_with = "close_sessions", help = text().keep_sessions)]
        keep_sessions: bool,
        #[arg(long, help = text().close_sessions)]
        close_sessions: bool,
    },
    #[command(about = text().routes, help_template = template("routes"))]
    Routes {
        #[arg(long, help = text().routes_expand)]
        expand: bool,
        #[arg(long, help = text().routes_json)]
        json: bool,
    },
    #[command(about = text().paths, help_template = template("paths"))]
    Paths {
        #[command(flatten)]
        options: api::paths::Request,
        #[arg(long, help = text().paths_json)]
        json: bool,
    },
    #[command(about = text().refresh, help_template = template("refresh"))]
    Refresh,
    #[command(about = text().reload, help_template = template("reload"))]
    Reload,
    #[command(about = text().mcp, help_template = template("mcp"))]
    Mcp {
        #[arg(long, value_enum, default_value = "control", hide_default_value = true, hide_possible_values = true, value_name = "read|control|admin", help = text().access)]
        access: mcp::Access,
        #[arg(long, hide = !cfg!(feature = "codemode"), help = text().codemode)]
        codemode: bool,
    },
    #[command(about = text().events, help_template = template("events"))]
    Events,
    #[command(about = text().update, help_template = template("update"))]
    Update {
        #[arg(long, help = text().update_check)]
        check: bool,
    },
    #[command(about = text().help_command, help_template = template("help"))]
    Help {
        #[arg(value_parser = ["run", "stop", "intercept-cleanup", "tui", "configure", "status", "select", "routes", "paths", "refresh", "reload", "events", "update", "mcp", "help"], hide_possible_values = true, value_name = text().command_value, help = text().help_topics)]
        command: Option<String>,
    },
}

// Clap handles help before returning parsed arguments. Resolve the saved language
// first, including the global option on either side of the subcommand.
fn select_language(arguments: &[OsString]) {
    let mut directory = None;
    let mut options = arguments.iter().skip(1);
    while let Some(option) = options.next() {
        if option == "--" {
            break;
        }
        if option == "--directory" {
            directory = options.next().map(PathBuf::from);
        } else if let Some(value) = option.as_bytes().strip_prefix(b"--directory=") {
            directory = Some(PathBuf::from(OsStr::from_bytes(value)));
        }
    }
    #[derive(serde::Deserialize)]
    struct Preference {
        language: i18n::Language,
    }
    // A missing or malformed preference must allow help and configuration repair.
    let preference = storage::Paths::resolve(directory)
        .ok()
        .and_then(|paths| paths.read::<Preference>("settings.json").ok().flatten());
    i18n::set_language(preference.map(|value| value.language).unwrap_or_default());
}

fn main() -> ExitCode {
    let arguments: Vec<_> = std::env::args_os().collect();
    select_language(&arguments);
    let arguments = Arguments::try_parse_from(arguments).unwrap_or_else(|error| {
        if error.use_stderr() {
            eprintln!("{}", text().arguments);
            std::process::exit(2);
        }
        error.exit()
    });
    if arguments.settings_from.is_some() && !matches!(arguments.command, Some(Command::Run)) {
        eprintln!("{}", text().arguments);
        return ExitCode::from(2);
    }
    match execute(arguments) {
        Ok(code) => code,
        Err(error) => {
            if error.is::<api::client::SessionConflict>()
                || error.is::<api::client::RestartRequired>()
            {
                eprintln!("{error}");
            } else {
                eprintln!("{}: {error}", text().error);
            }
            ExitCode::FAILURE
        }
    }
}

fn execute(arguments: Arguments) -> Result<ExitCode> {
    let command = arguments.command.unwrap_or(Command::Tui);
    let writable_paths = || -> Result<storage::Paths> {
        let paths = storage::Paths::resolve(arguments.directory.clone())?;
        paths.ensure_directory()?;
        Ok(paths)
    };
    match command {
        Command::ActivateSystemService => {
            let paths = storage::Paths::resolve(arguments.directory.clone())?;
            activate_system_service(&paths, arguments.directory.is_some())
        }
        Command::Help { command } => print_help(command.as_deref()),
        Command::Status { json, check } => {
            let available = automation::status(
                &storage::Paths::resolve(arguments.directory)?,
                json.then(|| std::io::stdout().lock()),
            )?;
            return Ok(if check && !available {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            });
        }
        Command::Configure {
            wireguard: Some(file),
            ..
        } => subscription::wireguard::import(&writable_paths()?, &file),
        Command::Configure { merge, .. } => {
            automation::configure(&writable_paths()?, std::io::stdin().lock(), merge)
        }
        Command::Select {
            node,
            persist,
            keep_sessions,
            close_sessions,
        } => {
            use api::client::Sessions;
            let sessions = if keep_sessions {
                Some(Sessions::Keep)
            } else if close_sessions {
                Some(Sessions::Close)
            } else {
                None
            };
            api::client::select(
                &storage::Paths::resolve(arguments.directory)?,
                &node,
                persist,
                sessions,
            )
        }
        Command::Routes { expand, json } => {
            interface::list_routes(&storage::Paths::resolve(arguments.directory)?, expand, json)
        }
        Command::Paths { options, json } => api::client::measure_paths(
            &storage::Paths::resolve(arguments.directory)?,
            options,
            json,
        ),
        Command::Refresh => api::client::refresh(&storage::Paths::resolve(arguments.directory)?),
        Command::Reload => api::client::reload(&storage::Paths::resolve(arguments.directory)?),
        Command::Mcp { access, codemode } => mcp::run(
            storage::Paths::resolve(arguments.directory)?,
            access,
            codemode,
        ),
        Command::Events => api::client::events(&storage::Paths::resolve(arguments.directory)?),
        Command::Update { check } => update::run(check),
        Command::InterceptCleanup => {
            intercept::cleanup(&storage::Paths::resolve(arguments.directory)?)
        }
        Command::Stop => {
            let paths = storage::Paths::resolve(arguments.directory.clone())?;
            println!("{}", stop::request(&paths, arguments.directory.is_some())?);
            Ok(())
        }
        Command::Run => {
            let source = arguments
                .settings_from
                .or_else(|| std::env::var_os("PROXYWATCH_SETTINGS_FROM").map(PathBuf::from));
            monitor::run(&writable_paths()?, source.as_deref())
        }
        Command::Tui => interface::run(&writable_paths()?, arguments.directory.is_some()),
    }?;
    Ok(ExitCode::SUCCESS)
}

// The installer also reaches this entry point when a previous version saved settings
// in a root console but could not start a service there.
fn activate_system_service(paths: &storage::Paths, explicit_directory: bool) -> Result<()> {
    use runtime_text::message;
    use user_service::{Applied, Scope, UserService};
    if !paths.has_settings() {
        return Ok(());
    }
    let Some(service) = UserService::installed(paths.directory(), explicit_directory)
        .filter(|service| service.scope() == Scope::System)
    else {
        eprintln!("{}", message!(system_activation_unavailable));
        return Ok(());
    };
    if !service.stopped() {
        return Ok(());
    }
    let settings = paths.load_settings()?;
    if paths.lock().is_err() || !handover::conflicts(&settings).is_empty() {
        eprintln!("{}", message!(system_activation_busy));
        return Ok(());
    }
    if xray_binary::inspect_binary(&settings.xray_binary).is_none() {
        eprintln!("{}", message!(system_activation_xray));
        return Ok(());
    }
    anyhow::ensure!(
        matches!(service.apply(true), Applied::Started),
        message!(system_activation_failed)
    );
    println!("{}", message!(system_activation_started));
    Ok(())
}

fn print_help(command: Option<&str>) -> Result<()> {
    let mut definition = Arguments::command();
    definition.build();
    let help = match command {
        Some(command) => definition
            .find_subcommand_mut(command)
            .context(text().arguments)?,
        None => &mut definition,
    };
    help.print_help()?;
    Ok(())
}
