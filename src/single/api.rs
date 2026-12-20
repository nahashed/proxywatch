use crate::{runtime_text::message, storage::Paths};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    fs::{self, File, Permissions},
    io::{BufWriter, Seek, Write},
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::Path,
    process::{Child, Command, Stdio},
};
use tempfile::{Builder, TempDir};

// Xray also creates a lock file next to the socket. A fresh private directory
// prevents a stale socket from being mistaken for this child's control plane.
pub(super) struct Api {
    binary: String,
    pub(super) directory: TempDir,
    pub geo_dir: Option<String>,
    pub socket: String,
}

pub(super) fn socket_path(root: &Path) -> Option<String> {
    let path = root.join("api.sock");
    let name = path.to_str()?;
    // Darwin has 104 bytes including the terminating NUL. Xray interprets
    // commas as permission separators and gRPC treats the endpoint as a URI.
    (name.len() < 104 && !name.contains([',', '?', '#', '%'])).then(|| name.to_owned())
}

// Xray may need more than a pipe buffer before it starts reading. Keep its
// input seekable and never write subscription data to a named file in /tmp.
fn input_file(directory: &Path, data: &Value) -> Result<File> {
    let mut file = tempfile::tempfile_in(directory)?;
    let meta = file.metadata()?;
    ensure!(meta.nlink() == 0, message!(xray_control));
    if meta.mode() & 0o077 != 0 {
        file.set_permissions(Permissions::from_mode(0o600))?;
    }
    {
        let mut writer = BufWriter::new(&mut file);
        serde_json::to_writer(&mut writer, data)?;
        writer.flush()?;
    }
    file.rewind()?;
    Ok(file)
}

impl Api {
    pub fn new(paths: &Paths, binary: &str) -> Result<Self> {
        paths.ensure_directory()?;
        let mut builder = Builder::new();
        builder
            .prefix("pw")
            .permissions(Permissions::from_mode(0o700));
        let root = paths.runtime_directory(true)?.canonicalize()?;
        let directory = if socket_path(&root.join("pwXXXXXX")).is_some() {
            builder.tempdir_in(root)?
        } else {
            // Termux sets TMPDIR to a writable private directory.
            builder.tempdir_in(crate::storage::temporary_directory().canonicalize()?)?
        };
        let socket = socket_path(directory.path()).context(message!(xray_control))?;
        Ok(Self {
            binary: binary.to_owned(),
            directory,
            geo_dir: None,
            socket,
        })
    }

    pub fn ready(&self) -> Result<bool> {
        let metadata = match fs::symlink_metadata(&self.socket) {
            Ok(meta) => meta,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        };
        ensure!(metadata.file_type().is_socket(), message!(xray_control));
        // bind() makes the socket visible before Xray applies chmod(0600).
        // The caller enforces the startup timeout. Never connect before chmod.
        Ok(metadata.permissions().mode() & 0o777 == 0o600)
    }

    fn command(&self, input: Option<&Value>) -> Result<Command> {
        let mut cmd = crate::engine::xray_command(&self.binary);
        cmd.env_remove("XRAY_LOCATION_ASSET")
            .env_remove("xray.location.asset")
            .stderr(Stdio::null())
            .stdin(Stdio::null());
        if let Some(dir) = &self.geo_dir {
            cmd.env("XRAY_LOCATION_ASSET", dir);
        }
        if let Some(data) = input {
            // Entware keeps /opt on flash. Prefer the router's RAM-backed /tmp,
            // falling back to the private directory if it cannot hold the input.
            let file = if crate::ENTWARE {
                input_file(Path::new("/tmp"), data)
                    .or_else(|_| input_file(self.directory.path(), data))?
            } else {
                input_file(self.directory.path(), data)?
            };
            cmd.stdin(Stdio::from(file));
        }
        Ok(cmd)
    }

    pub fn launch(&self, config: &Value) -> Result<Child> {
        self.command(Some(config))?
            .args(["run", "-format", "json", "-config", "stdin:"])
            .stdout(if config["log"]["access"] == "" {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .spawn()
            .context(message!(start_xray))
    }

    pub fn check(&self, config: &Value) -> Result<()> {
        let status = self
            .command(Some(config))?
            .args(["run", "-test", "-c", "stdin:"])
            .stdout(Stdio::null())
            .status()?;
        ensure!(status.success(), message!(prepare_xray));
        Ok(())
    }

    pub fn call(&self, command: &str, args: &[&str], input: Option<&Value>) -> Result<Vec<u8>> {
        let mut cmd = self.command(input)?;
        cmd.args(["api", command])
            .arg(format!("--server=unix://{}", self.socket))
            .args(args);
        if input.is_some() {
            cmd.arg("stdin:");
        }
        // Xray bounds RPCs to three seconds by default. Never pass through
        // diagnostics: they can include the subscription's private values.
        let result = cmd.output().context(message!(xray_control))?;
        ensure!(result.status.success(), message!(xray_control));
        Ok(result.stdout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xray_input_is_anonymous_private_and_rewound() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data = serde_json::json!({"rules": "fixture".repeat(20_000)});
        let file = input_file(dir.path(), &data)?;
        assert_eq!(file.metadata()?.nlink(), 0);
        assert_eq!(file.metadata()?.mode() & 0o077, 0);
        assert!(fs::read_dir(dir.path())?.next().is_none());
        assert_eq!(serde_json::from_reader::<_, Value>(file)?, data);
        Ok(())
    }
}
