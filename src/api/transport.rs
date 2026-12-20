use super::{Shared, http, loopback};
use crate::{
    runtime_text::message,
    storage::{Paths, Settings},
};
use anyhow::{Context, Result, ensure};
use hyper_util::rt::TokioIo;
use std::{
    fs::{self, Permissions},
    io::{self, ErrorKind},
    net::TcpListener,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};
use tokio::{
    runtime::Runtime,
    sync::{Semaphore, oneshot},
    task::JoinSet,
    time::{sleep, timeout},
};

struct SocketFile {
    path: PathBuf,
    inode: u64,
    device: u64,
    owner: u32,
}

impl SocketFile {
    fn inspect(path: &Path) -> io::Result<Self> {
        let info = fs::symlink_metadata(path)?;
        if !info.file_type().is_socket() {
            return Err(ErrorKind::AlreadyExists.into());
        }
        Ok(Self {
            path: path.to_owned(),
            inode: info.ino(),
            device: info.dev(),
            owner: info.uid(),
        })
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            meta.file_type().is_socket() && meta.dev() == self.device && meta.ino() == self.inode
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn bind_unix(paths: &Paths, rt: &Runtime) -> Result<(UnixListener, SocketFile)> {
    paths.ensure_directory()?;
    let path = paths.runtime_directory(true)?.join("api.sock");
    let listener = match UnixListener::bind(&path) {
        Ok(listener) => listener,
        Err(error) if error.kind() == ErrorKind::AddrInUse => {
            // A refused connection is the only case where a previous daemon's
            // socket may be removed. Leave regular files and live sockets alone.
            let metadata = fs::symlink_metadata(&path)?;
            ensure!(metadata.file_type().is_socket(), message!(api_unavailable));
            let result = rt.block_on(async {
                timeout(
                    Duration::from_millis(200),
                    tokio::net::UnixStream::connect(&path),
                )
                .await
            });
            ensure!(
                matches!(result,Ok(Err(error)) if error.kind()==ErrorKind::ConnectionRefused),
                message!(api_unavailable)
            );
            drop(SocketFile {
                path: path.clone(),
                inode: metadata.ino(),
                device: metadata.dev(),
                owner: metadata.uid(),
            });
            UnixListener::bind(&path)?
        }
        Err(error) => return Err(error.into()),
    };
    let guard = SocketFile::inspect(&path)?;
    fs::set_permissions(&path, Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    Ok((listener, guard))
}

#[derive(Clone, Copy)]
enum Endpoint {
    Control,
    Metrics,
    Clash,
}

enum Listener {
    Unix(tokio::net::UnixListener, SocketFile),
    Tcp(tokio::net::TcpListener, Endpoint),
}

async fn serve<I>(stream: I, shared: Arc<Shared>, endpoint: Endpoint)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |request| {
        let shared = shared.clone();
        async move {
            match endpoint {
                Endpoint::Clash => Ok(super::clash::respond(request, shared).await),
                _ => http::respond(request, shared, matches!(endpoint, Endpoint::Metrics)).await,
            }
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .keep_alive(false)
        .max_headers(64)
        .max_buf_size(16384);
    let _ = builder
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

impl Listener {
    async fn run(self, shared: Arc<Shared>) {
        let slots = Arc::new(Semaphore::new(32));
        loop {
            let permit = slots.clone().acquire_owned().await.unwrap();
            match &self {
                Self::Unix(listener, guard) => {
                    if let Ok((stream, _)) = listener.accept().await {
                        if stream
                            .peer_cred()
                            .is_ok_and(|cred| cred.uid() == guard.owner)
                        {
                            let shared = shared.clone();
                            tokio::spawn(async move {
                                let _permit = permit;
                                serve(stream, shared, Endpoint::Control).await;
                            });
                        }
                        continue;
                    }
                }
                Self::Tcp(listener, endpoint) => {
                    if let Ok((stream, _)) = listener.accept().await {
                        let endpoint = *endpoint;
                        let shared = shared.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            serve(stream, shared, endpoint).await;
                        });
                        continue;
                    }
                }
            }
            sleep(Duration::from_millis(100)).await;
        }
    }
}

pub(super) struct Worker {
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Worker {
    pub fn start(paths: &Paths, settings: &Settings, shared: Arc<Shared>) -> Result<Option<Self>> {
        if settings.api.listen.is_none()
            && settings.metrics_listen.is_none()
            && settings.clash_api.is_none()
        {
            return Ok(None);
        }
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let mut listeners = Vec::new();
        if settings.api.listen.as_deref() == Some("unix") {
            match bind_unix(paths, &rt) {
                Ok((listener, guard)) => {
                    let _context = rt.enter();
                    listeners.push(Listener::Unix(
                        tokio::net::UnixListener::from_std(listener)?,
                        guard,
                    ));
                }
                Err(_) => eprintln!("{}", message!(api_unavailable)),
            }
        }
        for (address, endpoint) in [
            (
                settings
                    .api
                    .listen
                    .as_deref()
                    .filter(|s| *s != "unix")
                    .map(loopback)
                    .transpose()?
                    .map(Into::into),
                Endpoint::Control,
            ),
            (
                settings
                    .metrics_listen
                    .as_deref()
                    .map(loopback)
                    .transpose()?
                    .map(Into::into),
                Endpoint::Metrics,
            ),
            (
                settings
                    .clash_api
                    .as_ref()
                    .map(|cfg| cfg.address())
                    .transpose()?,
                Endpoint::Clash,
            ),
        ] {
            if let Some(address) = address {
                let listener = TcpListener::bind(address).context(message!(api_start))?;
                listener.set_nonblocking(true)?;
                let _context = rt.enter();
                listeners.push(Listener::Tcp(
                    tokio::net::TcpListener::from_std(listener)?,
                    endpoint,
                ));
            }
        }
        if listeners.is_empty() {
            return Ok(None);
        }
        let (stop, receiver) = oneshot::channel();
        let worker = thread::Builder::new()
            .name("proxywatch-api".into())
            .spawn(move || {
                rt.block_on(async move {
                    let mut tasks = JoinSet::new();
                    for listener in listeners {
                        tasks.spawn(listener.run(shared.clone()));
                    }
                    let _ = receiver.await;
                })
            })
            .context(message!(api_start))?;
        Ok(Some(Self {
            stop: Some(stop),
            thread: Some(worker),
        }))
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(sender) = self.stop.take() {
            let _ = sender.send(());
        }
        if let Some(worker) = self.thread.take() {
            let _ = worker.join();
        }
    }
}
