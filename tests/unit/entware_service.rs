use super::*;

#[test]
fn only_the_pid_holding_the_installation_lock_can_be_controlled() {
    assert_eq!(state(Some(0), b"123\n", || Some(123)), State::Running(123));
    assert_eq!(state(Some(1), b"", || None), State::Stopped);
    for (code, reply, owner) in [
        (Some(0), "12", Some(99)),
        (Some(0), "1", Some(1)),
        (Some(0), "123", None),
        (Some(2), "123", Some(123)),
        (None, "", None),
        (Some(1), "123", Some(123)),
        (Some(0), "123\n456", Some(123)),
    ] {
        assert_eq!(state(code, reply.as_bytes(), || owner), State::Unknown);
    }
}

#[test]
fn custom_directories_never_select_the_entware_service() {
    for explicit in [true, false] {
        assert!(UserService::installed(Path::new("/opt/etc/other"), explicit).is_none());
    }
}

#[test]
fn bounded_probe_handles_output_and_reaps_a_stalled_child() {
    let mut reply = Command::new("/bin/sh");
    reply.args(["-c", "printf 123"]);
    let (status, output) = bounded_output(reply, 2).unwrap();
    assert!(status.success());
    assert_eq!(output, b"123");
    let mut stalled = Command::new("/bin/sh");
    stalled.args(["-c", "exec sleep 2"]);
    assert!(bounded_output(stalled, 0).is_none());
}
