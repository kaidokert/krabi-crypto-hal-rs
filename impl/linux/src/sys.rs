//! `AF_ALG` system calls. Every `unsafe` in the crate is here.

use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

/// Maximum bytes per AEAD request (AAD + payload + tag).
///
/// The operation socket's send buffer (`SO_SNDBUF`) must also fit the queued
/// request; requests exceeding the socket's send buffer fail with
/// `EMSGSIZE` rather than blocking `sendmsg`.
pub const MAX_AEAD_REQUEST: usize = 60 * 1024;

/// Run a system call, retrying while a signal interrupts it.
fn retry<T: PartialOrd + Default + Copy>(mut call: impl FnMut() -> T) -> io::Result<T> {
    loop {
        let result = call();
        if result >= T::default() {
            return Ok(result);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what)
}

/// A transform socket for algorithm `name` of kind `kind` ("hash", "aead").
pub fn bind(kind: &str, name: &str) -> io::Result<OwnedFd> {
    // SAFETY: all-zero is a valid `sockaddr_alg`.
    let mut address: libc::sockaddr_alg = unsafe { mem::zeroed() };
    // Strictly shorter than the field, so the zeroed tail terminates it.
    if kind.len() >= address.salg_type.len() || name.len() >= address.salg_name.len() {
        return Err(invalid("algorithm name too long"));
    }
    address.salg_family = libc::AF_ALG as libc::sa_family_t;
    address.salg_type[..kind.len()].copy_from_slice(kind.as_bytes());
    address.salg_name[..name.len()].copy_from_slice(name.as_bytes());

    // SAFETY: plain socket creation.
    let fd = retry(|| unsafe {
        libc::socket(libc::AF_ALG, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0)
    })?;
    // SAFETY: `fd` is a fresh descriptor we own.
    let socket = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: `address` is a fully initialised `sockaddr_alg` of the stated size.
    retry(|| unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            mem::size_of::<libc::sockaddr_alg>() as libc::socklen_t,
        )
    })?;
    Ok(socket)
}

/// A new operation socket. On a hash operation socket this copies the
/// running state.
pub fn accept(socket: &OwnedFd) -> io::Result<OwnedFd> {
    // SAFETY: null address arguments are permitted.
    let fd = retry(|| unsafe {
        libc::accept4(
            socket.as_raw_fd(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            libc::SOCK_CLOEXEC,
        )
    })?;
    // SAFETY: `fd` is a fresh descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn set_key(transform: &OwnedFd, key: &[u8]) -> io::Result<()> {
    // SAFETY: `key` is `key.len()` readable octets.
    retry(|| unsafe {
        libc::setsockopt(
            transform.as_raw_fd(),
            libc::SOL_ALG,
            libc::ALG_SET_KEY,
            key.as_ptr().cast(),
            key.len() as libc::socklen_t,
        )
    })
    .map(drop)
}

pub fn set_tag_len(transform: &OwnedFd, len: usize) -> io::Result<()> {
    // SAFETY: this option carries its value in the length argument.
    retry(|| unsafe {
        libc::setsockopt(
            transform.as_raw_fd(),
            libc::SOL_ALG,
            libc::ALG_SET_AEAD_AUTHSIZE,
            std::ptr::null(),
            len as libc::socklen_t,
        )
    })
    .map(drop)
}

/// Feed `data` to a hash, leaving it open for more.
pub fn send_more(op: &OwnedFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        // SAFETY: `data` is readable for its length.
        let sent = retry(|| unsafe {
            libc::send(
                op.as_raw_fd(),
                data.as_ptr().cast(),
                data.len(),
                libc::MSG_MORE,
            )
        })? as usize;
        if sent == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        data = &data[sent..];
    }
    Ok(())
}

/// The most a single `send` reaches a hash with in one request. The kernel
/// maps at most 16 pages of the caller's buffer per request, and an
/// unaligned buffer spans one page more than its length needs.
pub const ONE_REQUEST_MAX: usize = 15 * 4096;

/// Feed all of `data` to a hash in one request and end it, so a driver
/// that cannot carry state between requests sees one operation. Longer
/// than [`ONE_REQUEST_MAX`] is refused, as the kernel would split it.
pub fn send_last(op: &OwnedFd, data: &[u8]) -> io::Result<()> {
    if data.len() > ONE_REQUEST_MAX {
        return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
    }
    // SAFETY: `data` is readable for its length.
    let sent = retry(|| unsafe { libc::send(op.as_raw_fd(), data.as_ptr().cast(), data.len(), 0) })?
        as usize;
    if sent == data.len() {
        Ok(())
    } else {
        Err(io::ErrorKind::WriteZero.into())
    }
}

pub fn read_exact(op: &OwnedFd, out: &mut [u8]) -> io::Result<()> {
    // SAFETY: `out` is writable for its length.
    let got = retry(|| unsafe { libc::read(op.as_raw_fd(), out.as_mut_ptr().cast(), out.len()) })?;
    if got as usize == out.len() {
        Ok(())
    } else {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

/// Control-message storage, aligned as the kernel's header requires.
#[repr(C)]
union Control {
    _align: libc::cmsghdr,
    bytes: [u8; 128],
}

fn check_send_buffer(op: &OwnedFd, needed: usize) -> io::Result<()> {
    let mut sndbuf: libc::c_int = 0;
    let mut optlen = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `sndbuf` and `optlen` are valid out-parameters for `SO_SNDBUF`.
    retry(|| unsafe {
        libc::getsockopt(
            op.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw mut sndbuf).cast(),
            &raw mut optlen,
        )
    })?;
    // Linux doubles the requested SO_SNDBUF value internally to account for
    // sk_buff overhead; require half of the reported value to hold `needed`.
    let usable = usize::try_from(sndbuf).unwrap_or(0) / 2;
    if needed > usable {
        return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
    }
    Ok(())
}

/// One AEAD operation. The kernel's input is `aad`, then `payload`, then
/// `tag` when decrypting; `out` receives the associated data followed by the
/// result.
pub fn aead(
    op: &OwnedFd,
    encrypt: bool,
    nonce: &[u8; 12],
    aad: &[u8],
    payload: &[u8],
    tag: Option<&[u8]>,
    out: &mut [u8],
) -> io::Result<()> {
    #[repr(C)]
    struct Iv {
        len: u32,
        iv: [u8; 12],
    }
    let iv = Iv {
        len: 12,
        iv: *nonce,
    };
    let direction: u32 = if encrypt {
        libc::ALG_OP_ENCRYPT
    } else {
        libc::ALG_OP_DECRYPT
    } as u32;
    let aad_len = u32::try_from(aad.len()).map_err(|_| invalid("associated data too long"))?;

    let parts = [aad, payload, tag.unwrap_or(&[])];
    let total = parts
        .iter()
        .try_fold(0usize, |sum, part| sum.checked_add(part.len()))
        .filter(|&total| total <= MAX_AEAD_REQUEST)
        .ok_or_else(|| invalid("AEAD request too long"))?;
    check_send_buffer(op, total)?;

    let mut iov = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; 3];
    let mut count = 0;
    for part in parts {
        if !part.is_empty() {
            iov[count] = libc::iovec {
                iov_base: part.as_ptr().cast_mut().cast(),
                iov_len: part.len(),
            };
            count += 1;
        }
    }

    // SAFETY: CMSG_SPACE is pure arithmetic.
    let space = unsafe {
        libc::CMSG_SPACE(4) + libc::CMSG_SPACE(mem::size_of::<Iv>() as u32) + libc::CMSG_SPACE(4)
    } as usize;
    let mut control = Control { bytes: [0; 128] };
    assert!(space <= mem::size_of::<Control>());

    // SAFETY: all-zero is a valid `msghdr`.
    let mut message: libc::msghdr = unsafe { mem::zeroed() };
    message.msg_iov = iov.as_mut_ptr();
    message.msg_iovlen = count as _;
    message.msg_control = (&raw mut control).cast();
    message.msg_controllen = space as _;

    // SAFETY: the control buffer is zeroed, aligned for `cmsghdr` and
    // `space` long, exactly the room the three headers below need. Each
    // header pointer is checked before use, and each CMSG_DATA pointer is
    // written with a value of the length declared in its header.
    let sent = unsafe {
        let mut header = libc::CMSG_FIRSTHDR(&message);
        let mut put = |kind: libc::c_int, data: *const u8, len: usize| {
            assert!(!header.is_null(), "control buffer sized for three messages");
            (*header).cmsg_level = libc::SOL_ALG;
            (*header).cmsg_type = kind;
            (*header).cmsg_len = libc::CMSG_LEN(len as u32) as _;
            std::ptr::copy_nonoverlapping(data, libc::CMSG_DATA(header), len);
            header = libc::CMSG_NXTHDR(&message, header);
        };
        put(libc::ALG_SET_OP, (&raw const direction).cast(), 4);
        put(
            libc::ALG_SET_IV,
            (&raw const iv).cast(),
            mem::size_of::<Iv>(),
        );
        put(libc::ALG_SET_AEAD_ASSOCLEN, (&raw const aad_len).cast(), 4);
        retry(|| libc::sendmsg(op.as_raw_fd(), &message, 0))?
    };
    // A short send would run the cipher over a truncated request.
    if sent as usize != total {
        return Err(invalid("kernel accepted only part of the AEAD request"));
    }
    // A zero-length `read` on Linux returns 0 without invoking AF_ALG receive,
    // which would skip authentication when AAD and payload are both empty.
    if out.is_empty() {
        let mut scratch = [0u8; 1];
        // SAFETY: `scratch` is writable for 1 byte.
        let got = retry(|| unsafe {
            libc::read(op.as_raw_fd(), scratch.as_mut_ptr().cast(), scratch.len())
        })?;
        if got == 0 {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    } else {
        read_exact(op, out)
    }
}
