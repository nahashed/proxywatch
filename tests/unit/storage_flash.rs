use super::*;
use crate::storage::{Event, HISTORY_WINDOW};
use std::time::Instant;

fn add(state: &mut State, at: u64) {
    state.updated_at = at;
    state.history.push(Event {
        at,
        kind: "switch".into(),
        ..Default::default()
    });
}

#[test]
fn live_snapshot_is_current_before_the_first_checkpoint() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().into()))?;
    let disk = Paths::resolve(Some(temp.path().into()))?;
    let pending = serde_json::json!({"at": 1, "kind": "outage"});
    paths.write(
        "state.json",
        &serde_json::json!({"pending": [pending], "history": [pending]}),
    )?;
    let ram = temp.path().join("live.sqlite3");
    let writer = paths.start_writer(ram.clone(), Duration::from_secs(300))?;
    let mut state = paths.load_state()?;
    assert_eq!(state.pending.len(), 1);
    assert_eq!(state.history.len(), 1);
    for at in 2..=HISTORY_WINDOW as u64 + 2 {
        add(&mut state, at);
    }
    paths.save_state(&mut state)?;
    paths.save_state(&mut state)?;
    assert_eq!(state.history.len(), HISTORY_WINDOW);
    assert_eq!(paths.read_snapshot()?.updated_at, state.updated_at);
    assert_eq!(paths.load_state()?.history[0].at, 3);
    assert_eq!(disk.load_state()?.history.len(), 1);
    assert_eq!(latest(&reader(&ram)?)?, HISTORY_WINDOW as i64 + 2);
    drop(writer);
    assert!(!ram.exists());
    assert_eq!(latest(&disk.database()?)?, HISTORY_WINDOW as i64 + 2);
    let restored = disk.load_state()?;
    assert_eq!(restored.updated_at, state.updated_at);
    assert_eq!(restored.history[0].at, 3);
    assert_eq!(restored.pending.len(), 1);
    Ok(())
}

#[test]
fn failed_checkpoints_retry_without_duplicate_events() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().into()))?;
    let mut state = paths.load_state()?;
    let ram = temp.path().join("live.sqlite3");
    let writer = paths.start_writer(ram.clone(), Duration::from_secs(300))?;
    add(&mut state, 1);
    paths.save_state(&mut state)?;
    let mut source = reader(&ram)?;
    let mut durable = paths.database()?;
    durable.execute_batch(
        "CREATE TRIGGER fail BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'test'); END;",
    )?;
    assert!(checkpoint(&mut source, &mut durable).is_err());
    assert_eq!(latest(&durable)?, 0);
    assert_eq!(
        Paths::resolve(Some(temp.path().into()))?
            .read_snapshot()?
            .updated_at,
        0
    );
    durable.execute_batch("DROP TRIGGER fail;")?;
    add(&mut state, 2);
    paths.save_state(&mut state)?;
    checkpoint(&mut source, &mut durable)?;
    checkpoint(&mut source, &mut durable)?;
    assert_eq!(latest(&durable)?, 2);
    drop(source);
    drop(writer);
    assert_eq!(paths.load_state()?.history.len(), 2);
    Ok(())
}

#[test]
fn blocked_flash_does_not_block_updates_or_unboundedly_delay_stop() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().into()))?;
    let ram = temp.path().join("live.sqlite3");
    let writer = paths.start_writer(ram.clone(), Duration::from_millis(20))?;
    let mut state = paths.load_state()?;
    let mut disk = paths.database()?;
    let lock = disk.transaction_with_behavior(rusqlite::TransactionBehavior::Exclusive)?;
    std::thread::sleep(Duration::from_millis(100));
    let started = Instant::now();
    add(&mut state, 1);
    paths.save_state(&mut state)?;
    assert_eq!(paths.read_snapshot()?.updated_at, 1);
    assert!(started.elapsed() < Duration::from_secs(1));
    drop(writer);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(ram.exists());
    drop(lock);
    Ok(())
}

#[test]
fn failed_final_write_is_recovered_after_restart() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().into()))?;
    let mut state = paths.load_state()?;
    let ram = temp.path().join("live.sqlite3");
    let disk = paths.database()?;
    disk.execute_batch(
        "CREATE TRIGGER fail BEFORE INSERT ON events BEGIN SELECT RAISE(ABORT,'test'); END;",
    )?;
    let writer = paths.start_writer(ram.clone(), Duration::from_secs(300))?;
    add(&mut state, 1);
    paths.save_state(&mut state)?;
    drop(writer);
    assert!(ram.exists());
    assert_eq!(latest(&disk)?, 0);
    disk.execute_batch("DROP TRIGGER fail;")?;
    let writer = paths.start_writer(ram.clone(), Duration::from_secs(300))?;
    let mut state = paths.load_state()?;
    assert_eq!(state.history.len(), 1);
    add(&mut state, 2);
    paths.save_state(&mut state)?;
    drop(writer);
    assert!(!ram.exists());
    assert_eq!(latest(&disk)?, 2);
    assert_eq!(paths.load_state()?.history.len(), 2);
    Ok(())
}

#[test]
fn periodic_checkpoint_works_while_daemon_is_running() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().into()))?;
    let mut state = paths.load_state()?;
    let ram = temp.path().join("live.sqlite3");
    let disk = paths.database()?;
    let writer = paths.start_writer(ram, Duration::from_millis(30))?;
    for at in 1..=3 {
        add(&mut state, at);
        paths.save_state(&mut state)?;
    }
    let start = Instant::now();
    while latest(&disk)? < 3 && start.elapsed() < Duration::from_secs(2) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(latest(&disk)?, 3);
    drop(writer);
    assert_eq!(latest(&disk)?, 3);
    Ok(())
}

#[test]
fn subscription_refresh_is_visible_without_waiting_for_flash() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let paths = Paths::resolve(Some(temp.path().into()))?;
    let disk = Paths::resolve(Some(temp.path().into()))?;
    disk.write("subscription.json", &1)?;
    let writer = paths.start_writer(temp.path().join("live.sqlite3"), Duration::from_secs(300))?;
    paths.write("subscription.json", &2)?;
    paths.write("subscription.json", &3)?;
    assert_eq!(paths.read::<u32>("subscription.json")?, Some(3));
    assert_eq!(disk.read::<u32>("subscription.json")?, Some(1));
    drop(writer);
    assert_eq!(disk.read::<u32>("subscription.json")?, Some(3));
    Ok(())
}
