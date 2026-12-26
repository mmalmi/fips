use socket2::Socket;
use std::io;
use std::net::SocketAddr;

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(crate) fn bind_socket_to_interface(
    socket: &Socket,
    bind_addr: SocketAddr,
    interface: Option<&str>,
) -> io::Result<SocketAddr> {
    use std::ffi::CString;
    use std::num::NonZeroU32;

    let Some(interface) = interface else {
        return Ok(bind_addr);
    };
    let interface = CString::new(interface).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "interface contains a NUL byte")
    })?;
    let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
    let Some(index) = NonZeroU32::new(index) else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("interface {:?} does not exist", interface.to_string_lossy()),
        ));
    };
    if bind_addr.is_ipv4() {
        socket.bind_device_by_index_v4(Some(index))?;
    } else {
        socket.bind_device_by_index_v6(Some(index))?;
    }
    Ok(bind_addr)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
pub(crate) fn bind_socket_to_interface(
    socket: &Socket,
    bind_addr: SocketAddr,
    interface: Option<&str>,
) -> io::Result<SocketAddr> {
    match interface {
        None => Ok(bind_addr),
        Some(interface) => {
            socket
                .bind_device(Some(interface.as_bytes()))
                .map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("bind to interface {interface:?}: {error}"),
                    )
                })?;
            Ok(bind_addr)
        }
    }
}

#[cfg(target_os = "openbsd")]
fn openbsd_interface_addr(
    interface: &str,
    bind_addr: SocketAddr,
) -> io::Result<Option<SocketAddr>> {
    use std::ffi::CStr;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV6};
    use std::ptr;

    let mut list: *mut libc::ifaddrs = ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut found = None;
    let mut cursor = list;
    while !cursor.is_null() {
        let ifa = unsafe { &*cursor };
        let matches_name = !ifa.ifa_name.is_null()
            && unsafe { CStr::from_ptr(ifa.ifa_name) }.to_bytes() == interface.as_bytes();
        if matches_name && !ifa.ifa_addr.is_null() {
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if bind_addr.is_ipv4() && family == libc::AF_INET {
                let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                if !ip.is_unspecified() {
                    found = Some(SocketAddr::new(IpAddr::V4(ip), bind_addr.port()));
                    break;
                }
            } else if bind_addr.is_ipv6() && family == libc::AF_INET6 {
                let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                if !ip.is_unspecified() {
                    found = Some(SocketAddr::V6(SocketAddrV6::new(
                        ip,
                        bind_addr.port(),
                        sin6.sin6_flowinfo,
                        sin6.sin6_scope_id,
                    )));
                    break;
                }
            }
        }
        cursor = ifa.ifa_next;
    }
    unsafe {
        libc::freeifaddrs(list);
    }
    Ok(found)
}

#[cfg(target_os = "openbsd")]
pub(crate) fn bind_socket_to_interface(
    _socket: &Socket,
    bind_addr: SocketAddr,
    interface: Option<&str>,
) -> io::Result<SocketAddr> {
    let Some(interface) = interface else {
        return Ok(bind_addr);
    };
    let address = openbsd_interface_addr(interface, bind_addr)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!(
                "interface {interface:?} has no {} address",
                if bind_addr.is_ipv4() { "IPv4" } else { "IPv6" }
            ),
        )
    })?;
    if !bind_addr.ip().is_unspecified() {
        return Ok(bind_addr);
    }
    Ok(address)
}
