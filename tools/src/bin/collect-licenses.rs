use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};

#[path = "collect_licenses/notices.rs"]
mod notices;

const TARGETS: [&str; 7] = [
    "aarch64-unknown-linux-musl",
    "armv7-unknown-linux-musleabihf",
    "x86_64-unknown-linux-musl",
    "mipsel-unknown-linux-musl",
    "aarch64-linux-android",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
];

#[derive(Deserialize)]
struct Package {
    id: String,
    name: String,
    version: String,
    license: Option<String>,
    source: Option<String>,
    manifest_path: PathBuf,
    license_file: Option<PathBuf>,
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<Package>,
    resolve: Resolve,
}

#[derive(Deserialize)]
struct Resolve {
    root: String,
}

struct Dependency {
    package: Package,
    targets: BTreeSet<&'static str>,
}

fn dependencies(root: &Path, vendor: Option<&Path>) -> Result<Vec<Dependency>> {
    let mut options = vec!["--locked".to_owned(), "--offline".to_owned()];
    if let Some(vendor) = vendor {
        let path = vendor.canonicalize().context("locate vendor directory")?;
        options.extend([
            "--config".into(),
            r#"source.crates-io.replace-with="vendored-sources""#.into(),
            "--config".into(),
            format!(
                "source.vendored-sources.directory={}",
                serde_json::to_string(&path)?
            ),
        ]);
    }

    let cargo = |target: &str, args: &[&str]| -> Result<Vec<u8>> {
        let output = Command::new("cargo")
            .args(&options)
            .args(args)
            .args((target == "mipsel-unknown-linux-musl").then_some("--no-default-features"))
            .current_dir(root)
            .stderr(Stdio::inherit())
            .output()?;
        ensure!(
            output.status.success(),
            "cargo {} failed: {}",
            args[0],
            output.status
        );
        Ok(output.stdout)
    };
    let mut dependencies = BTreeMap::new();
    for target in TARGETS {
        let metadata: Metadata = serde_json::from_slice(&cargo(
            target,
            &[
                "metadata",
                "--format-version",
                "1",
                "--filter-platform",
                target,
            ],
        )?)?;
        // Metadata includes dev-dependencies. Only normal edges reach the shipped binary.
        let tree = String::from_utf8(cargo(
            target,
            &[
                "tree", "--target", target, "--edges", "normal", "--prefix", "none", "--format",
                "{p}", "--color", "never",
            ],
        )?)?;
        let mut packages = HashMap::new();
        for package in metadata.packages {
            let key = format!("{} v{}", package.name, package.version);
            ensure!(
                packages.insert(key.clone(), package).is_none(),
                "ambiguous package sources for {key}"
            );
        }
        let mut selected = BTreeSet::new();
        for line in tree.lines() {
            let mut fields = line.split_whitespace();
            let name = fields.next().context("missing package name")?;
            let version = fields.next().context("missing package version")?;
            selected.insert(format!("{name} {version}"));
        }
        for key in selected {
            let package = packages
                .remove(&key)
                .with_context(|| format!("missing metadata for {key}"))?;
            if package.id != metadata.resolve.root {
                let id = package.id.clone();
                let dependency = dependencies
                    .entry((package.name.clone(), package.version.clone()))
                    .or_insert_with(|| Dependency {
                        package,
                        targets: BTreeSet::new(),
                    });
                ensure!(
                    dependency.package.id == id,
                    "inconsistent package sources for {key}"
                );
                dependency.targets.insert(target);
            }
        }
    }
    Ok(dependencies.into_values().collect())
}

#[derive(Serialize)]
struct IndexEntry {
    name: String,
    version: String,
    license: Option<String>,
    source: Option<String>,
    targets: BTreeSet<&'static str>,
    directory: String,
    files: Vec<String>,
}

fn checksums(root: &Path, mut paths: Vec<PathBuf>) -> Result<String> {
    use std::fmt::Write as _;
    paths.sort();
    let mut output = String::new();
    for path in paths {
        let hash = digest(&SHA256, &fs::read(root.join(&path))?);
        for byte in hash.as_ref() {
            write!(output, "{byte:02x}")?;
        }
        writeln!(output, "  {}", path.display())?;
    }
    Ok(output)
}

fn collect(root: &Path, output: &Path, vendor: Option<&Path>) -> Result<()> {
    ensure!(
        !output.try_exists()? && !output.is_symlink(),
        "output already exists: {}",
        output.display()
    );
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let temporary = tempfile::tempdir_in(parent)?;
    let stage = temporary.path().join("notices");
    fs::create_dir(&stage)?;
    let mut index = Vec::new();
    let mut paths = Vec::new();
    for Dependency { package, targets } in dependencies(root, vendor)? {
        let directory = format!("{}-{}", package.name, package.version);
        let files = notices::collect(root, &package)
            .with_context(|| format!("collecting notices for {directory}"))?;
        let names = files.keys().cloned().collect();
        for (name, data) in files {
            let path = PathBuf::from(&directory).join(&name);
            ensure!(
                notices::safe_relative(Path::new(&name)) && !data.is_empty(),
                "invalid notice file {name} in {directory}"
            );
            fs::create_dir_all(stage.join(&path).parent().context("missing parent")?)?;
            fs::write(stage.join(&path), data)?;
            paths.push(path);
        }
        index.push(IndexEntry {
            name: package.name,
            version: package.version,
            license: package.license,
            source: package.source,
            targets,
            directory,
            files: names,
        });
    }
    let mut json = serde_json::to_vec_pretty(&index)?;
    json.push(b'\n');
    fs::write(stage.join("index.json"), json)?;
    fs::write(
        stage.join("cargo-inputs.sha256"),
        checksums(root, vec!["Cargo.toml".into(), "Cargo.lock".into()])?,
    )?;
    paths.extend([PathBuf::from("index.json"), "cargo-inputs.sha256".into()]);
    fs::write(stage.join("SHA256SUMS"), checksums(&stage, paths)?)?;
    fs::rename(stage, output)?;
    Ok(())
}

const USAGE: &str = "Usage: collect-licenses [--vendor DIRECTORY] NEW_OUTPUT_DIRECTORY";

fn main() -> Result<()> {
    let mut output = None;
    let mut vendor = None;
    let mut args = env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--help" || arg == "-h" {
            println!("{USAGE}");
            return Ok(());
        } else if arg == "--vendor" && vendor.is_none() {
            vendor = Some(PathBuf::from(args.next().context(USAGE)?));
        } else if !arg.to_string_lossy().starts_with('-') && output.is_none() {
            output = Some(PathBuf::from(arg));
        } else {
            bail!("{USAGE}");
        }
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .context("missing project root")?;
    collect(root, &output.context(USAGE)?, vendor.as_deref())
}
