//! Linux adapters for `krabi-crypto-hal` (`AF_ALG`, TPM 2.0) and `rand_core`
//! (`/dev/hwrng`, TPM 2.0).

#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

#[allow(unsafe_code)]
mod sys;
mod tpm;

/// The longest message [`KernelOneShot`] hashes.
pub use sys::ONE_REQUEST_MAX as ONE_SHOT_MAX;

use krabi_crypto_hal::alg::{Aes128Gcm, Sha256};
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, AeadParams, Error, ErrorKind, ErrorType, Hash, HashParams,
    HashSnapshot, Key, State,
};
use rand_core::{TryCryptoRng, TryRng};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use tpm2_protocol::data::{TpmRc, TpmRcBase};
use zeroize::{Zeroize, Zeroizing};

pub use sys::MAX_AEAD_REQUEST;
#[cfg(test)]
use tpm::parse_get_random;
pub use tpm::{Tpm, TpmKey};

/// A failed operation, with the code the kernel or the TPM gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinuxError {
    /// A system call failed with this `errno`.
    Os(i32),
    /// The TPM answered with this response code.
    Tpm(u32),
    /// A failure that came with no code.
    Other(ErrorKind),
}

impl From<ErrorKind> for LinuxError {
    fn from(kind: ErrorKind) -> Self {
        Self::Other(kind)
    }
}

impl From<std::io::Error> for LinuxError {
    fn from(e: std::io::Error) -> Self {
        match e.raw_os_error() {
            Some(errno) => Self::Os(errno),
            None if e.kind() == std::io::ErrorKind::InvalidInput => Self::Other(ErrorKind::Length),
            None => Self::Other(ErrorKind::Backend),
        }
    }
}

impl Error for LinuxError {
    fn kind(&self) -> ErrorKind {
        match *self {
            Self::Os(libc::ENOENT | libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT | libc::ENODEV) => {
                ErrorKind::Unsupported
            }
            Self::Os(libc::EACCES | libc::EPERM) => ErrorKind::Denied,
            Self::Os(libc::EBUSY | libc::EAGAIN) => ErrorKind::Busy,
            Self::Os(libc::EMSGSIZE) => ErrorKind::Length,
            Self::Os(libc::EINVAL) => ErrorKind::InvalidInput,
            Self::Os(_) => ErrorKind::Backend,
            Self::Tpm(code) => match TpmRc::try_from(code) {
                Ok(TpmRc::Warn(TpmRcBase::Retry | TpmRcBase::Yielded)) => ErrorKind::Busy,
                Ok(TpmRc::Fmt0(TpmRcBase::Initialize)) => ErrorKind::NotReady,
                Ok(TpmRc::Warn(
                    TpmRcBase::ObjectMemory | TpmRcBase::SessionMemory | TpmRcBase::Memory,
                )) => ErrorKind::NoSlot,
                Ok(TpmRc::Warn(TpmRcBase::Lockout)) => ErrorKind::Denied,
                _ => ErrorKind::Backend,
            },
            Self::Other(kind) => kind,
        }
    }
}

impl core::fmt::Display for LinuxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Os(errno) => write!(f, "{}", std::io::Error::from_raw_os_error(*errno)),
            Self::Tpm(code) => write!(f, "TPM response code {code:#x}"),
            Self::Other(kind) => write!(f, "{kind}"),
        }
    }
}

impl std::error::Error for LinuxError {}

/// Linux kernel crypto API (`AF_ALG`) adapter for SHA-256 and AES-128-GCM.
pub struct KernelCrypto {
    sha256: Option<OwnedFd>,
    sha256_name: String,
    gcm_name: String,
}

impl Default for KernelCrypto {
    fn default() -> Self {
        Self {
            sha256: None,
            sha256_name: "sha256".into(),
            gcm_name: "gcm(aes)".into(),
        }
    }
}

impl KernelCrypto {
    /// Create a kernel crypto API handle using the kernel's default drivers.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind SHA-256 to the named kernel driver, such as `sha256-generic`,
    /// in place of the kernel's choice.
    pub fn with_sha256_driver(mut self, driver: &str) -> Self {
        self.sha256 = None;
        self.sha256_name = driver.into();
        self
    }

    /// Bind AES-128-GCM keys to the named kernel driver in place of the
    /// kernel's choice.
    pub fn with_gcm_driver(mut self, driver: &str) -> Self {
        self.gcm_name = driver.into();
        self
    }

    /// The kernel driver serving SHA-256 for this machine. Binds first, since
    /// the bind can load the driver's module.
    pub fn sha256_driver(&mut self) -> Result<String, LinuxError> {
        self.sha256()?;
        driver_for(&self.sha256_name)
    }

    /// The kernel driver serving AES-128-GCM keys from this machine.
    pub fn gcm_driver(&self) -> Result<String, LinuxError> {
        drop(sys::bind("aead", &self.gcm_name)?);
        driver_for(&self.gcm_name)
    }

    fn sha256(&mut self) -> Result<&OwnedFd, LinuxError> {
        if self.sha256.is_none() {
            self.sha256 = Some(sys::bind("hash", &self.sha256_name)?);
        }
        Ok(self.sha256.as_ref().expect("just set"))
    }
}

/// Returns the highest-priority non-internal `/proc/crypto` driver matching `name`.
fn driver_for(name: &str) -> Result<String, LinuxError> {
    let text = std::fs::read_to_string("/proc/crypto")?;
    best_driver(&text, name).ok_or(ErrorKind::Unsupported.into())
}

fn best_driver(proc_crypto: &str, name: &str) -> Option<String> {
    let mut best: Option<(i64, &str)> = None;
    for entry in proc_crypto.split("\n\n") {
        let field = |key: &str| {
            entry.lines().find_map(|line| {
                let (k, v) = line.split_once(':')?;
                (k.trim() == key).then(|| v.trim())
            })
        };
        let (Some(algorithm), Some(driver)) = (field("name"), field("driver")) else {
            continue;
        };
        if (algorithm != name && driver != name) || field("internal") == Some("yes") {
            continue;
        }
        let priority = field("priority").and_then(|p| p.parse().ok()).unwrap_or(0);
        if best.is_none_or(|(p, _)| priority > p) {
            best = Some((priority, driver));
        }
    }
    best.map(|(_, driver)| driver.to_string())
}

impl ErrorType for KernelCrypto {
    type Error = LinuxError;
}

impl HashParams<Sha256> for KernelCrypto {
    /// An operation socket holding the kernel's running hash.
    type State = OwnedFd;
}

impl Hash<Sha256> for KernelCrypto {
    fn init(&mut self) -> Result<State<Sha256, OwnedFd>, LinuxError> {
        let transform = self.sha256()?;
        sys::accept(transform)
            .map(State::new)
            .map_err(LinuxError::from)
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, OwnedFd>,
        data: &[u8],
    ) -> Result<(), LinuxError> {
        sys::send_more(state.as_inner(), data).map_err(LinuxError::from)
    }

    fn finalize(
        &mut self,
        state: State<Sha256, OwnedFd>,
        out: &mut [u8; 32],
    ) -> Result<(), LinuxError> {
        sys::read_exact(state.as_inner(), out).map_err(LinuxError::from)
    }
}

impl HashSnapshot<Sha256> for KernelCrypto {
    fn snapshot(
        &mut self,
        state: &State<Sha256, OwnedFd>,
        out: &mut [u8; 32],
    ) -> Result<(), LinuxError> {
        // Accepting on an operation socket asks the kernel to copy the
        // running state into a new one.
        let copy = sys::accept(state.as_inner())?;
        sys::read_exact(&copy, out).map_err(LinuxError::from)
    }
}

impl AeadParams<Aes128Gcm> for KernelCrypto {
    /// A transform socket with the key installed. The key octets are in the
    /// kernel and cannot be read back.
    type Key = OwnedFd;
}

impl AeadImportKey<Aes128Gcm> for KernelCrypto {
    fn import_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128Gcm, OwnedFd>, LinuxError> {
        let transform = sys::bind("aead", &self.gcm_name)?;
        sys::set_key(&transform, raw)?;
        sys::set_tag_len(&transform, 16)?;
        Ok(Key::new(transform))
    }
}

impl Aead<Aes128Gcm> for KernelCrypto {
    /// Requests are limited to [`MAX_AEAD_REQUEST`] octets of associated
    /// data, payload and tag together; longer ones fail with [`ErrorKind::Length`].
    fn seal(
        &mut self,
        key: &Key<Aes128Gcm, OwnedFd>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), LinuxError> {
        let result = (|| {
            let len = aad
                .len()
                .checked_add(buf.len())
                .and_then(|n| n.checked_add(16))
                .filter(|&n| n <= MAX_AEAD_REQUEST)
                .ok_or(ErrorKind::Length)?;
            let mut out = vec![0u8; len];
            let op = sys::accept(key.as_inner())?;
            sys::aead(&op, true, nonce, aad, buf, None, &mut out)?;
            let (ciphertext, computed) = out[aad.len()..].split_at(buf.len());
            buf.copy_from_slice(ciphertext);
            tag.copy_from_slice(computed);
            Ok(())
        })();
        if result.is_err() {
            tag.zeroize();
        }
        result
    }

    fn open(
        &mut self,
        key: &Key<Aes128Gcm, OwnedFd>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        let result = (|| {
            let len = aad.len().checked_add(buf.len()).ok_or(ErrorKind::Length)?;
            if len
                .checked_add(tag.len())
                .is_none_or(|n| n > MAX_AEAD_REQUEST)
            {
                return Err(ErrorKind::Length.into());
            }
            let mut out = vec![0u8; len];
            let op = sys::accept(key.as_inner())?;
            let outcome = sys::aead(&op, false, nonce, aad, buf, Some(tag), &mut out)
                .map_err(LinuxError::from);
            if outcome.is_ok() {
                buf.copy_from_slice(&out[aad.len()..]);
            }
            // The scratch copy holds plaintext either way.
            out.zeroize();
            outcome
        })();
        if result.is_err() {
            buf.zeroize();
        }
        result.map_err(AeadError::from)
    }
}

/// Single-request `AF_ALG` SHA-256 adapter that buffers the full message (up
/// to [`ONE_SHOT_MAX`] bytes) for drivers without multi-part state.
pub struct KernelOneShot {
    transform: Option<OwnedFd>,
    name: String,
}

impl KernelOneShot {
    /// SHA-256 as the kernel chooses it.
    pub fn new() -> Self {
        Self::with_driver("sha256")
    }

    /// SHA-256 bound to the named kernel driver.
    pub fn with_driver(driver: &str) -> Self {
        Self {
            transform: None,
            name: driver.into(),
        }
    }

    /// The kernel driver serving this machine.
    pub fn driver(&mut self) -> Result<String, LinuxError> {
        self.transform()?;
        driver_for(&self.name)
    }

    fn transform(&mut self) -> Result<&OwnedFd, LinuxError> {
        if self.transform.is_none() {
            self.transform = Some(sys::bind("hash", &self.name)?);
        }
        Ok(self.transform.as_ref().expect("just set"))
    }

    fn one_request(&mut self, data: &[u8], out: &mut [u8; 32]) -> Result<(), LinuxError> {
        let op = sys::accept(self.transform()?)?;
        sys::send_last(&op, data)?;
        sys::read_exact(&op, out).map_err(LinuxError::from)
    }
}

impl Default for KernelOneShot {
    fn default() -> Self {
        Self::new()
    }
}

impl ErrorType for KernelOneShot {
    type Error = LinuxError;
}

impl HashParams<Sha256> for KernelOneShot {
    /// The message so far.
    type State = Zeroizing<Vec<u8>>;
}

impl Hash<Sha256> for KernelOneShot {
    fn init(&mut self) -> Result<State<Sha256, Zeroizing<Vec<u8>>>, LinuxError> {
        self.transform()?;
        Ok(State::new(Zeroizing::new(Vec::new())))
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Zeroizing<Vec<u8>>>,
        data: &[u8],
    ) -> Result<(), LinuxError> {
        if state
            .as_inner()
            .len()
            .checked_add(data.len())
            .is_none_or(|n| n > ONE_SHOT_MAX)
        {
            return Err(ErrorKind::Length.into());
        }
        state.as_inner_mut().extend_from_slice(data);
        Ok(())
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Zeroizing<Vec<u8>>>,
        out: &mut [u8; 32],
    ) -> Result<(), LinuxError> {
        self.one_request(state.as_inner(), out)
    }

    fn digest(&mut self, data: &[u8], out: &mut [u8; 32]) -> Result<(), LinuxError> {
        self.one_request(data, out)
    }
}

impl HashSnapshot<Sha256> for KernelOneShot {
    fn snapshot(
        &mut self,
        state: &State<Sha256, Zeroizing<Vec<u8>>>,
        out: &mut [u8; 32],
    ) -> Result<(), LinuxError> {
        self.one_request(state.as_inner(), out)
    }
}

/// `/dev/hwrng`: the kernel's current hardware generator, unconditioned by
/// the kernel's own pool.
pub struct HwRng(File);

impl HwRng {
    /// Open `/dev/hwrng`.
    pub fn open() -> Result<Self, LinuxError> {
        File::open("/dev/hwrng").map(Self).map_err(LinuxError::from)
    }
}

impl TryRng for HwRng {
    type Error = LinuxError;

    fn try_next_u32(&mut self) -> Result<u32, LinuxError> {
        let mut bytes = Zeroizing::new([0u8; 4]);
        self.try_fill_bytes(&mut bytes[..])?;
        Ok(u32::from_le_bytes(*bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, LinuxError> {
        let mut bytes = Zeroizing::new([0u8; 8]);
        self.try_fill_bytes(&mut bytes[..])?;
        Ok(u64::from_le_bytes(*bytes))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), LinuxError> {
        self.0.read_exact(out).map_err(|e| {
            out.zeroize();
            LinuxError::from(e)
        })
    }
}

impl TryCryptoRng for HwRng {}

/// A TPM 2.0, through the kernel's resource manager, used as a generator.
pub struct TpmRng(File);

impl TpmRng {
    /// Open `/dev/tpmrm0` for random byte generation.
    pub fn open() -> Result<Self, LinuxError> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tpmrm0")
            .map(Self)
            .map_err(LinuxError::from)
    }

    fn get_random(&mut self, out: &mut [u8]) -> Result<usize, LinuxError> {
        let want = out.len().min(tpm::TPM_RANDOM_CHUNK) as u16;
        let mut command = [0u8; 32];
        let len = tpm::marshal_get_random(want, &mut command)?;
        self.0.write_all(&command[..len])?;
        let mut response = [0u8; 12 + tpm::TPM_RANDOM_CHUNK];
        let result = loop {
            match self.0.read(&mut response) {
                Ok(n) => break tpm::parse_get_random(&response[..n], out),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => break Err(LinuxError::from(e)),
            }
        };
        response.zeroize();
        result
    }
}

impl TryRng for TpmRng {
    type Error = LinuxError;

    fn try_next_u32(&mut self) -> Result<u32, LinuxError> {
        let mut bytes = Zeroizing::new([0u8; 4]);
        self.try_fill_bytes(&mut bytes[..])?;
        Ok(u32::from_le_bytes(*bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, LinuxError> {
        let mut bytes = Zeroizing::new([0u8; 8]);
        self.try_fill_bytes(&mut bytes[..])?;
        Ok(u64::from_le_bytes(*bytes))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), LinuxError> {
        let mut filled = 0;
        while filled < out.len() {
            match self.get_random(&mut out[filled..]) {
                Ok(n) => filled += n,
                Err(e) => {
                    out.zeroize();
                    return Err(e);
                }
            }
        }
        Ok(())
    }
}

impl TryCryptoRng for TpmRng {}

#[cfg(test)]
mod tests;
