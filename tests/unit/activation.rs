use super::*;
use std::{
    net::{Ipv4Addr, TcpStream, UdpSocket},
    os::fd::{AsRawFd, IntoRawFd},
};

fn inherited() -> Result<TcpListener> {
    Ok(TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?)
}

#[test]
fn descriptor_names_are_required_unique_and_independent_of_order() -> Result<()> {
    let mut order = Vec::new();
    let sockets = collect(2, "socks:http", |fd| {
        let listener = inherited()?;
        order.push((fd, listener.local_addr()?));
        Ok(listener)
    })?;
    assert_eq!(sockets[0].as_ref().unwrap().local_addr()?, order[1].1);
    assert_eq!(sockets[1].as_ref().unwrap().local_addr()?, order[0].1);
    assert!(sockets[2].is_none());
    assert_eq!([order[0].0, order[1].0], [3, 4]);
    for (count, names) in [
        (2, "http:http"),
        (1, ""),
        (1, "http:socks"),
        (2, "http"),
        (1, "other"),
        (4, "socks:mixed:http:other"),
    ] {
        assert!(collect(count, names, |_| inherited()).is_err());
    }
    Ok(())
}

#[test]
fn activation_rejects_wrong_addresses_ports_and_disabled_protocols() -> Result<()> {
    for (address, port) in [(Ipv4Addr::UNSPECIFIED, true), (Ipv4Addr::LOCALHOST, false)] {
        let listener = inherited()?;
        let ports = [port.then_some(listener.local_addr()?.port()), None, None];
        assert!(Relay::bind(address.into(), ports, [Some(listener), None, None], []).is_err());
    }
    let listener = inherited()?;
    assert!(
        Relay::bind(
            Ipv4Addr::LOCALHOST.into(),
            [Some(0), None, None],
            [Some(listener), None, None],
            []
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn only_inherited_tcp_listeners_are_accepted_and_not_passed_to_children() -> Result<()> {
    fn clear_flag(fd: RawFd) {
        // SAFETY: the test owns fd and only clears its descriptor flag.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_SETFD, 0) }, 0);
    }
    let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    assert!(validate(udp.as_raw_fd()).is_err());
    let listener = inherited()?;
    let stream = TcpStream::connect(listener.local_addr()?)?;
    assert!(validate(stream.as_raw_fd()).is_err());
    let fd = listener.into_raw_fd();
    clear_flag(fd);
    let listener = claim(fd)?;
    // SAFETY: listener owns fd and F_GETFD does not require a third argument.
    assert_eq!(
        unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_GETFD) },
        libc::FD_CLOEXEC
    );
    Ok(())
}
