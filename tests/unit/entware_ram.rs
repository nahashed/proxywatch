use super::*;
use std::os::unix::fs::symlink;

fn executable(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, Permissions::from_mode(0o700))?;
    Ok(())
}

#[test]
fn image_is_private_complete_and_removed_after_use() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("original");
    let target = root.path().join("xray");
    let data = vec![0xa5; 1_048_593];
    executable(&source, &data)?;
    let image = copy(&source, &target, |_| true)?;
    assert_eq!(fs::metadata(&image)?.mode() & 0o777, 0o500);
    fs::write(&source, b"replacement")?;
    assert_eq!(fs::read(&image)?, data);
    drop(image);
    assert!(!target.exists());
    Ok(())
}

#[test]
fn low_memory_or_missing_execute_permission_leaves_no_partial_image() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("original");
    let target = root.path().join("xray");
    executable(&source, b"image")?;
    assert!(copy(&source, &target, |_| false).is_err());
    assert!(copy(&source, &target, |bytes| bytes > 0).is_err());
    fs::set_permissions(&source, Permissions::from_mode(0o600))?;
    assert!(copy(&source, &target, |_| true).is_err());
    assert!(!target.exists());
    Ok(())
}

#[test]
fn cleanup_never_follows_a_stale_symlink() -> Result<()> {
    let root = tempfile::tempdir()?;
    let source = root.path().join("original");
    let target = root.path().join("xray");
    executable(&source, b"original")?;
    symlink(&source, &target)?;
    assert!(copy(&source, &target, |_| true).is_err());
    remove_stale(root.path())?;
    remove_stale(root.path())?;
    assert_eq!(fs::read(source)?, b"original");
    Ok(())
}
