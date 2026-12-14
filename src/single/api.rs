use crate::{runtime_text::message, storage::Paths};
use anyhow::{Context, Result, ensure};
use serde_json::Value;
use std::{
    fs::{self, Permissions},
    io::Seek,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::Path,
    process::{Child, Command, Stdio},
};
use tempfile::{Builder, TempDir};

// Xray also creates a lock file next to the socket. A fresh private directory
// prevents a stale socket from being mistaken for this child's control plane.
pub(super) struct Api {
    binary: String,
    directory: TempDir,
    pub geo_dir: Option<String>,
    pub socket: String,
}

fn socket_path(root: &Path) -> Option<String> {
    let path = root.join("api.sock");
    let name = path.to_str()?;
    // Darwin has 104 bytes including the terminating NUL. Xray interprets
    // commas as permission separators and gRPC treats the endpoint as a URI.
    (name.len() < 104 && !name.contains([',', '?', '#', '%'])).then(|| name.to_owned())
}

impl Api {
    pub fn new(paths: &Paths, binary: &str) -> Result<Self> {
        paths.ensure_directory()?;
        let mut builder = Builder::new();
        builder
            .prefix("pw")
            .permissions(Permissions::from_mode(0o700));
        let root = paths.directory().canonicalize()?;
        let directory = if socket_path(&root.join("pwXXXXXX")).is_some() {
            builder.tempdir_in(root)?
        } else {
            // Termux sets TMPDIR to a writable private directory.
            builder.tempdir_in(std::env::temp_dir().canonicalize()?)?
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
        let mut cmd = Command::new(&self.binary);
        cmd.env_remove("XRAY_LOCATION_CONFDIR")
            .env_remove("xray.location.confdir")
            .env_remove("XRAY_LOCATION_ASSET")
            .env_remove("xray.location.asset")
            .stderr(Stdio::null())
            .stdin(Stdio::null());
        if let Some(dir) = &self.geo_dir {
            cmd.env("XRAY_LOCATION_ASSET", dir);
        }
        if let Some(data) = input {
            // An anonymous file also works for configurations larger than a pipe.
            let mut file = tempfile::tempfile_in(self.directory.path())?;
            serde_json::to_writer(&mut file, data)?;
            file.rewind()?;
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

    #[cfg(test)]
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
        // The CLI bounds RPCs to three seconds. Never pass through Xray
        // diagnostics: they can include the subscription's private values.
        let result = cmd.output().context(message!(xray_control))?;
        ensure!(result.status.success(), message!(xray_control));
        Ok(result.stdout)
    }
}
