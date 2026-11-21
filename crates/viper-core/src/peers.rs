//! Peercred verification (DESIGN.md §3): the kernel tells us who is on the
//! other end of the socket; the self-reported pid in `$peer.hello` must
//! match, and the peer UID must equal the core's.

use std::os::unix::net::UnixStream;

/// Kernel-provided credentials of the socket peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: u32,
    pub uid: u32,
}

/// Linux: `SO_PEERCRED` fills `struct ucred { pid, uid, gid }`.
#[cfg(target_os = "linux")]
pub fn peer_cred(stream: &UnixStream) -> std::io::Result<PeerCred> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: getsockopt with SO_PEERCRED writes a ucred into a buffer of
    // the correct size; the fd is valid because `stream` is alive.
    let cred = unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let rc = libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        );
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        cred
    };
    Ok(PeerCred {
        pid: cred.pid as u32,
        uid: cred.uid,
    })
}

/// macOS: `getpeereid` gives the uid; `LOCAL_PEEREPID` the pid.
#[cfg(target_os = "macos")]
pub fn peer_cred(stream: &UnixStream) -> std::io::Result<PeerCred> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: getpeereid writes uid/gid into valid pointers; the fd is
    // valid because `stream` is alive.
    let (uid, pid) = unsafe {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        if libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        if libc::getsockopt(
            stream.as_raw_fd(),
            0, // SOL_LOCAL
            libc::LOCAL_PEEREPID,
            &mut pid as *mut libc::pid_t as *mut libc::c_void,
            &mut len,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        (uid, pid)
    };
    Ok(PeerCred {
        pid: pid as u32,
        uid,
    })
}

/// The effective UID of this process.
pub fn own_uid() -> u32 {
    // SAFETY: geteuid is always safe to call.
    unsafe { libc::geteuid() }
}

/// Verify the peer: kernel-reported pid must equal the pid self-reported in
/// `$peer.hello`, and the peer UID must equal ours (cross-user access is
/// refused, DESIGN.md §13).
pub fn verify_peer(stream: &UnixStream, claimed_pid: u32) -> Result<PeerCred, String> {
    let cred = peer_cred(stream).map_err(|e| format!("peercred failed: {e}"))?;
    if cred.pid != claimed_pid {
        return Err(format!(
            "pid mismatch: $peer.hello claims {claimed_pid}, kernel says {}",
            cred.pid
        ));
    }
    let own = own_uid();
    if cred.uid != own {
        return Err(format!("uid mismatch: peer {}, core {own}", cred.uid));
    }
    Ok(cred)
}
