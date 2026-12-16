use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};

use super::Package;

pub(super) fn safe_relative(path: &Path) -> bool {
    !path.as_os_str().is_empty()
        && path
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
}

fn files_in(directory: &Path) -> Result<Vec<PathBuf>> {
    fn visit(directory: &Path, files: &mut Vec<PathBuf>) -> Result<()> {
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                visit(&entry.path(), files)?;
            } else if entry.path().is_file() {
                files.push(entry.path());
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    visit(directory, &mut files)?;
    files.sort();
    Ok(files)
}

fn legal_file(path: &Path) -> bool {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    let legal_prefix = [
        "license",
        "licence",
        "copying",
        "copyright",
        "notice",
        "authors",
        "unlicense",
        "third-party",
        "third_party",
    ]
    .iter()
    .any(|prefix| {
        name.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(['.', '_', '-']))
    });
    legal_prefix
        || path.parent().and_then(Path::file_name).is_some_and(|p| {
            p.eq_ignore_ascii_case("licenses") || p.eq_ignore_ascii_case("licences")
        })
}

fn comment(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("//")
        || line.starts_with("/*")
        || line.starts_with('*')
        || line
            .strip_prefix(['#', '@', ';'])
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
}

// Preserve grants and attribution from individual source headers. Keep the order of
// the first occurrence of each comment, and record every file where it was found.
fn source_notices(source: &Path, folders: &[&str]) -> Result<Vec<u8>> {
    let mut blocks: Vec<(String, Vec<PathBuf>)> = Vec::new();
    let mut positions = HashMap::new();
    for folder in folders {
        for path in files_in(&source.join(folder))? {
            if !matches!(
                path.extension().and_then(|s| s.to_str()),
                Some("rs" | "c" | "h" | "inl" | "S" | "asm" | "pl")
            ) {
                continue;
            }
            let contents = fs::read_to_string(&path)?;
            let mut lines = Vec::new();
            for line in contents.lines().chain(std::iter::once("")) {
                if comment(line) {
                    lines.push(line);
                } else if !lines.is_empty() {
                    let text = lines.join("\n");
                    lines.clear();
                    let lower = text.to_ascii_lowercase();
                    if [
                        "copyright",
                        "permission is hereby granted",
                        "written by",
                        "original author",
                        "derived from",
                    ]
                    .iter()
                    .any(|term| lower.contains(term))
                    {
                        let position = positions.entry(text.clone()).or_insert_with(|| {
                            blocks.push((text, Vec::new()));
                            blocks.len() - 1
                        });
                        blocks[*position]
                            .1
                            .push(path.strip_prefix(source)?.to_owned());
                    }
                }
            }
        }
    }
    ensure!(
        !blocks.is_empty(),
        "source notices missing from {}",
        source.display()
    );
    let mut output = Vec::new();
    for (text, paths) in blocks {
        let paths = paths
            .iter()
            .map(|p| p.to_string_lossy())
            .collect::<Vec<_>>()
            .join("\n");
        output.push(format!("{paths}\n\n{text}"));
    }
    Ok(format!("{}\n", output.join("\n\n")).into_bytes())
}

fn sqlite_dedication(source: &Path) -> Result<Vec<u8>> {
    // SQLite puts the public-domain dedication in the amalgamation itself.
    let contents = fs::read(source.join("sqlite3/sqlite3.c"))?;
    let mut output = Vec::new();
    for line in contents.split_inclusive(|&byte| byte == b'\n') {
        if line.starts_with(b"** The author disclaims copyright") || !output.is_empty() {
            output.extend_from_slice(line);
            if line
                .windows(b"May you share freely".len())
                .any(|words| words == b"May you share freely")
            {
                return Ok(output);
            }
        }
    }
    anyhow::bail!("missing SQLite public-domain dedication")
}

pub(super) fn collect(root: &Path, package: &Package) -> Result<BTreeMap<String, Vec<u8>>> {
    let source = package
        .manifest_path
        .parent()
        .context("missing crate directory")?;
    let mut files = BTreeMap::new();
    for path in files_in(source)? {
        if legal_file(&path) {
            files.insert(
                path.strip_prefix(source)?
                    .to_str()
                    .context("non-UTF-8 notice path")?
                    .to_owned(),
                fs::read(&path)?,
            );
        }
    }
    if let Some(path) = &package.license_file {
        ensure!(
            safe_relative(path),
            "invalid license_file: {}",
            path.display()
        );
        files.insert(
            path.to_str().context("non-UTF-8 license_file")?.to_owned(),
            fs::read(source.join(path))?,
        );
    }
    // The subcrates omit the workspace license from 65683b3eb73a1818287357ddf2c3fddd23d281d4.
    // rquickjs-sys also ships the engine's separate quickjs/LICENSE.
    if package.version == "0.15.0"
        && matches!(
            package.name.as_str(),
            "rquickjs-core" | "rquickjs-macro" | "rquickjs-sys"
        )
    {
        files.insert(
            "LICENSE".into(),
            fs::read(root.join("deploy/licenses/rquickjs/LICENSE"))?,
        );
    }
    // These objc2 workspace crates refer to ../../LICENSE.md outside their tarballs.
    // The full MIT terms came from upstream ee9a7ada2131f5944b8750428e265c15632f2a19.
    if files.is_empty()
        && matches!(
            (package.name.as_str(), package.version.as_str()),
            ("block2", "0.6.2")
                | ("dispatch2", "0.3.1")
                | ("objc2", "0.6.5")
                | ("objc2-encode", "4.1.0")
        )
    {
        for name in ["LICENSE.md", "LICENSE-MIT.txt"] {
            files.insert(
                name.into(),
                fs::read(root.join("deploy/licenses/objc2").join(name))?,
            );
        }
    }
    ensure!(
        !files.is_empty(),
        "upstream license files missing for {}",
        package.id
    );
    match package.name.as_str() {
        "ring" => {
            files.insert(
                "SOURCE-NOTICES.txt".into(),
                source_notices(
                    source,
                    &["crypto", "include", "pregenerated", "src", "third_party"],
                )?,
            );
        }
        "rustls-webpki" => {
            files.insert(
                "SOURCE-NOTICES.txt".into(),
                source_notices(source, &["src"])?,
            );
        }
        "webpki-roots" | "unsafe-libyaml" => {
            // These readmes identify the source of the derived data or library.
            files.insert("README.md".into(), fs::read(source.join("README.md"))?);
        }
        "libsqlite3-sys" => {
            files.insert("sqlite3/DEDICATION.txt".into(), sqlite_dedication(source)?);
        }
        _ => {}
    }
    Ok(files)
}
