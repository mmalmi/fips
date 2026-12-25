//! Permission-safe Unix control-socket creation.

use std::path::Path;
use tokio::net::UnixListener;

const SOCKET_DIR_MODE: u32 = 0o750;
/// Create a socket directory and missing ancestors without granting access to
/// other users, even when the process starts with a permissive umask.
pub fn make_parent(parent: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(SOCKET_DIR_MODE)
        .create(parent)
}

/// Look up the `fips` group GID using thread-safe `getgrnam_r`.
pub fn lookup_fips_gid() -> Option<libc::gid_t> {
    let group_name = std::ffi::CString::new("fips").ok()?;
    let mut grp: libc::group = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::group = std::ptr::null_mut();
    let mut buf = vec![0u8; 4096];
    loop {
        let rc = unsafe {
            libc::getgrnam_r(
                group_name.as_ptr(),
                &mut grp,
                buf.as_mut_ptr().cast::<libc::c_char>(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 {
            return (!result.is_null()).then_some(grp.gr_gid);
        }
        if rc == libc::ERANGE && buf.len() < 65_536 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        return None;
    }
}

/// Set group ownership of `path` to the `fips` group without following symlinks.
pub fn lchown_to_fips_group(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Some(gid) = lookup_fips_gid() else {
        tracing::debug!(
            "'fips' group not found, skipping chown for {}",
            path.display()
        );
        return false;
    };
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let ret = unsafe { libc::lchown(c_path.as_ptr(), u32::MAX, gid) };
    if ret != 0 {
        tracing::warn!(
            path = %path.display(),
            error = %std::io::Error::last_os_error(),
            "Failed to lchown control socket path to 'fips' group"
        );
        return false;
    }
    true
}

/// Refuse to unlink non-socket paths when cleaning up a stale Unix socket.
pub fn remove_stale_unix_socket(path: &Path, label: &str) -> Result<(), std::io::Error> {
    use std::os::unix::fs::FileTypeExt;

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    if !meta.file_type().is_socket() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            format!(
                "{label} path exists and is not a Unix socket: {}",
                path.display()
            ),
        ));
    }
    match std::os::unix::net::UnixStream::connect(path) {
        Ok(_) => Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!("{label} already in use: {}", path.display()),
        )),
        Err(_) => {
            tracing::debug!(path = %path.display(), "Removing stale {label}");
            std::fs::remove_file(path)
        }
    }
}

/// Grant `fips` group ownership and `0o770` access to a newly bound Unix
/// socket, leaving it at `0o700` (owner-only) if the `fips` group is absent or
/// `lchown` fails.
pub fn grant_fips_group_access(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    if !lchown_to_fips_group(path) {
        return false;
    }
    if let Err(error) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o770)) {
        tracing::warn!(
            path = %path.display(),
            error = %error,
            "Failed to set group permissions on Unix socket after lchown to 'fips' group"
        );
        return false;
    }
    true
}

/// Bind a Unix listener at `path` for its owner alone (`0o700`) without
/// changing file creation permissions for threads in the embedding application.
/// Call [`grant_fips_group_access`] afterward to open the socket to the `fips`
/// group when present.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn bind(path: &Path) -> std::io::Result<UnixListener> {
    use socket2::{Domain, SockAddr, Socket, Type};
    use std::os::fd::AsRawFd;

    let addr = SockAddr::unix(path)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    // Linux derives the new filesystem socket's permissions from the socket
    // descriptor's mode, further restricted by the caller's umask.
    // SAFETY: the owned socket descriptor is valid throughout fchmod.
    if unsafe { libc::fchmod(socket.as_raw_fd(), 0o700) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr)?;
    socket.listen(1024)?;
    UnixListener::from_std(socket.into())
}

/// Bind a Unix listener for its owner alone (`0o700`) without exposing its
/// inode or changing the process umask. On BSD systems the listener's kernel
/// address is its staging name. Clients reach the same socket inode at the
/// requested path. Call [`grant_fips_group_access`] afterward to open the
/// socket to the `fips` group when present.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn bind(path: &Path) -> std::io::Result<UnixListener> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    socket2::SockAddr::unix(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Hard-link publication needs the staging inode on the destination filesystem.
    let mut private_dir = tempfile::Builder::new();
    private_dir
        .prefix(".fips-")
        .permissions(std::fs::Permissions::from_mode(0o700));
    let staging = private_dir.tempdir_in(parent)?;
    let staged = staging.path().join("s");
    let alias;
    let bind_path = if socket2::SockAddr::unix(&staged).is_ok() {
        staged.clone()
    } else {
        // The requested address may fit sun_path even though the extra private
        // directory does not. Bind through a shorter, private directory alias.
        alias = private_dir.tempdir()?;
        symlink(staging.path().canonicalize()?, alias.path().join("d"))?;
        alias.path().join("d/s")
    };
    let listener = UnixListener::bind(bind_path)?;
    let mode = std::fs::symlink_metadata(&staged)?.permissions().mode() & 0o700;
    std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(mode))?;
    // Never replace an existing listener, file or symlink in the destination.
    std::fs::hard_link(&staged, path)?;
    Ok(listener)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    fn mode(path: &Path) -> u32 {
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    #[tokio::test]
    async fn a_valid_long_control_path_can_be_published_without_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let mut parent = dir.path().join("p");
        while socket2::SockAddr::unix(parent.join("s")).is_ok() {
            parent = parent.with_file_name(format!(
                "{}x",
                parent.file_name().unwrap().to_string_lossy()
            ));
        }
        let mut name = parent.file_name().unwrap().to_string_lossy().into_owned();
        name.pop();
        parent.set_file_name(name);
        make_parent(&parent).unwrap();
        let path = parent.join("s");
        let _listener = bind(&path).unwrap();
        let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
        assert!(bind(&path).is_err());
    }

    #[tokio::test]
    async fn concurrent_control_socket_and_wallet_creation_preserve_permissions() {
        const MASK: &str = "FIPS_SOCKPERM_TEST_UMASK";
        let Some(mask) = std::env::var_os(MASK) else {
            // umask belongs to the entire process. Use a child for each mask
            // so these fixtures cannot change permissions in unrelated tests.
            for mask in ["000", "022", "077"] {
                let status = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "utils::sockperm::tests::concurrent_control_socket_and_wallet_creation_preserve_permissions"])
                    .env(MASK, mask)
                    .status().unwrap();
                assert!(status.success());
            }
            return;
        };
        let mask = u32::from_str_radix(mask.to_str().unwrap(), 8).unwrap();
        // SAFETY: this is a dedicated child process, with no other test running.
        unsafe { libc::umask(mask as libc::mode_t) };
        let dir = tempfile::tempdir().unwrap();
        let parent = dir.path().join("run/fips");
        make_parent(&parent).unwrap();
        assert_eq!(mode(parent.parent().unwrap()), SOCKET_DIR_MODE & !mask);
        assert_eq!(mode(&parent), SOCKET_DIR_MODE & !mask);
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                barrier.wait();
                for index in 0..128 {
                    let wallet = parent.join(format!("wallet-{index}"));
                    std::fs::DirBuilder::new()
                        .mode(0o777)
                        .create(&wallet)
                        .unwrap();
                    assert_eq!(mode(&wallet), 0o777 & !mask);
                }
            });
            barrier.wait();
            let path = parent.join("control.sock");
            for _ in 0..32 {
                let listener = bind(&path).unwrap();
                assert_eq!(mode(&path), 0o700 & !mask);
                assert!(bind(&path).is_err());
                let _client = std::os::unix::net::UnixStream::connect(&path).unwrap();
                drop(listener);
                std::fs::remove_file(&path).unwrap();
            }
        });
        // SAFETY: all fixture workers have exited and this process now terminates.
        assert_eq!(unsafe { libc::umask(0o077) } as u32, mask);
    }
}
