//! Entware keeps the live SQLite database on tmpfs. The daemon, TUI and CLI
//! share the same snapshot. Only the checkpoint thread touches persistent
//! storage after startup, and it releases its RAM transaction before disk I/O.
use super::{Connection, Mutex, Paths, State, message};
use anyhow::Result;
use rusqlite::OpenFlags;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    time::Duration,
};

#[cfg(target_os = "linux")]
const INTERVAL: Duration = Duration::from_secs(300);
const FINAL_WAIT: Duration = Duration::from_millis(1500);
#[cfg(any(test, target_os = "linux"))]
const LAST_ID: &str = include_str!("../../data/sql/latest-event-id.sql");
const MAX_PENDING: i64 = 4096;

// Coalesce refreshes, and never hold the queue lock across USB I/O.
#[derive(Clone, Default)]
struct Cache(Arc<Mutex<Option<Arc<[u8]>>>>);

#[cfg(any(test, target_os = "linux"))]
impl Cache {
    fn flush(&self, directory: &Path) -> Result<()> {
        use std::io::Write;
        let Some(bytes) = self.0.lock().unwrap().clone() else {
            return Ok(());
        };
        Paths::persist_file(directory, "subscription.json", |file| {
            file.write_all(&bytes)?;
            Ok(())
        })?;
        let mut slot = self.0.lock().unwrap();
        if slot
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &bytes))
        {
            *slot = None;
        }
        Ok(())
    }
}

pub(super) struct Live {
    cache: Cache,
    path: PathBuf,
    connection: Connection,
    wake: mpsc::SyncSender<()>,
    next_flush: i64,
}

pub(crate) struct Writer<'a> {
    live: &'a Mutex<Option<Live>>,
    done: mpsc::Receiver<bool>,
}

impl Paths {
    pub(crate) fn start_state_writer(&self) -> Result<Option<Writer<'_>>> {
        #[cfg(target_os = "linux")]
        if crate::ENTWARE {
            let path =
                crate::intercept::volatile_directory(Path::new("/tmp"), &self.directory, true)?
                    .join("state.sqlite3");
            return self.start_writer(path, INTERVAL).map(Some);
        }
        Ok(None)
    }

    pub(super) fn state_path(&self) -> Result<PathBuf> {
        if let Some(live) = self.live.lock().unwrap().as_ref() {
            return Ok(live.path.clone());
        }
        #[cfg(target_os = "linux")]
        if crate::ENTWARE {
            let path =
                crate::intercept::volatile_directory(Path::new("/tmp"), &self.directory, false)?
                    .join("state.sqlite3");
            if path.try_exists()? {
                return Ok(path);
            }
        }
        Ok(self.directory.join("state.sqlite3"))
    }

    #[cfg(any(test, target_os = "linux"))]
    fn start_writer(&self, path: PathBuf, interval: Duration) -> Result<Writer<'_>> {
        let mut durable = self.database()?;
        let last = latest(&durable)?;
        if !path.try_exists()? {
            let file = tempfile::NamedTempFile::new_in(path.parent().unwrap())?;
            let mut live = Connection::open(file.path())?;
            live.execute_batch(include_str!("../../data/sql/create-schema-v1.sql"))?;
            copy(
                &mut durable,
                &mut live,
                last.saturating_sub(super::HISTORY_WINDOW as i64),
            )?;
            drop(live);
            file.persist_noclobber(&path)?;
        }
        let connection = Connection::open(&path)?;
        connection.busy_timeout(Duration::from_secs(1))?;
        // The journal is volatile too. Do not issue fsync while serving the LAN.
        connection.pragma_update(None, "synchronous", "OFF")?;
        anyhow::ensure!(latest(&connection)? >= last, message!(read_state));
        let mut source = reader(&path)?;
        let (wake, requests) = mpsc::sync_channel(1);
        let cache = Cache::default();
        let pending = cache.clone();
        let directory = self.directory.clone();
        let (done, finished) = mpsc::channel();
        std::thread::Builder::new()
            .name("state-writer".into())
            .spawn(move || {
                loop {
                    let stopping = matches!(
                        requests.recv_timeout(interval),
                        Err(mpsc::RecvTimeoutError::Disconnected)
                    );
                    let result = checkpoint(&mut source, &mut durable);
                    let saved = pending.flush(&directory);
                    if result.is_err() || saved.is_err() {
                        eprintln!("{}", message!(save_checkpoint));
                    }
                    if stopping {
                        drop(source);
                        drop(durable);
                        let _ = done.send(result.is_ok());
                        break;
                    }
                }
            })?;
        *self.live.lock().unwrap() = Some(Live {
            cache,
            path,
            connection,
            wake,
            next_flush: last + MAX_PENDING / 2,
        });
        Ok(Writer {
            live: &self.live,
            done: finished,
        })
    }
}

pub(super) fn reader(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.busy_timeout(Duration::from_secs(1))?;
    Ok(db)
}

#[cfg(any(test, target_os = "linux"))]
fn latest(db: &Connection) -> Result<i64> {
    Ok(db.query_row(LAST_ID, [], |row| row.get(0))?)
}

#[cfg(any(test, target_os = "linux"))]
fn checkpoint(source: &mut Connection, durable: &mut Connection) -> Result<()> {
    let last = latest(durable)?;
    copy(source, durable, last)
}

#[cfg(any(test, target_os = "linux"))]
fn copy(source: &mut Connection, destination: &mut Connection, after: i64) -> Result<()> {
    let (snapshot, events) = {
        let tx = source.transaction()?;
        let snapshot: String = tx.query_row(super::READ_SNAPSHOT, [], |row| row.get(0))?;
        let events = tx
            .prepare(include_str!("../../data/sql/copy-events.sql"))?
            .query_map([after], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        (snapshot, events)
    };
    let tx = destination.transaction()?;
    tx.execute(
        include_str!("../../data/sql/upsert-snapshot.sql"),
        [snapshot],
    )?;
    {
        let mut insert = tx.prepare(include_str!("../../data/sql/restore-event.sql"))?;
        for (id, at, kind, data) in events {
            insert.execute(rusqlite::params![id, at, kind, data])?;
        }
    }
    tx.commit()?;
    Ok(())
}

impl Live {
    pub(super) fn queue_cache(&self, bytes: Vec<u8>) {
        *self.cache.0.lock().unwrap() = Some(bytes.into());
    }

    pub(super) fn cache(&self) -> Option<Arc<[u8]>> {
        self.cache.0.lock().unwrap().clone()
    }

    pub(super) fn save(&mut self, state: &mut State) -> Result<()> {
        let events = state.history.len() != state.saved_history;
        let tx = self.connection.transaction()?;
        super::write_snapshot(&tx, state)?;
        if events {
            tx.execute(
                include_str!("../../data/sql/trim-live-events.sql"),
                [MAX_PENDING],
            )?;
        }
        tx.commit()?;
        state
            .history
            .drain(..state.history.len().saturating_sub(super::HISTORY_WINDOW));
        state.saved_history = state.history.len();
        if events {
            let last = self.connection.last_insert_rowid();
            if last >= self.next_flush {
                let _ = self.wake.try_send(());
                self.next_flush = last + MAX_PENDING / 2;
            }
        }
        Ok(())
    }
}

impl Drop for Writer<'_> {
    fn drop(&mut self) {
        let Some(live) = self.live.lock().unwrap().take() else {
            return;
        };
        let path = live.path.clone();
        drop(live);
        if self.done.recv_timeout(FINAL_WAIT) == Ok(true) {
            // A failed or interrupted checkpoint must remain recoverable on restart.
            let _ = fs::remove_file(path);
        } else {
            eprintln!("{}", message!(save_checkpoint));
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/storage_flash.rs"]
mod tests;
