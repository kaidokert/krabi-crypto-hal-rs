//! Silicon Labs EFM32PG26 Secure Engine adapter using the Secure mailbox PAC.
//!
//! Enable the Cargo feature matching the board's part number, for example
//! `efm32pg26b500f3200im68`. Only one part may be selected in the application.
//!
//! Board code owns SEMAILBOX clocking, TrustZone attribution, interrupt policy,
//! and linker placement. After those prerequisites are established it may
//! claim [`Pg26Crypto`]. This crate serializes the mailbox, bounds every wait,
//! decodes SE responses, and wipes failed decryption and derivation output.
//!
//! Borrow [`Pg26Crypto::machine`] and [`Pg26Crypto::rng`] from the same owner.
//! P-256 generation requires support for wrapped private keys in the SE.
//! The shared secret and symmetric keys reside in application memory.
//!
//! A TX timeout, mailbox protocol error or TRNG failure poisons the owner.
//! After submission the SE can still access stack-backed DMA descriptors.
//! If completion cannot be confirmed, the adapter requests a system reset
//! before those descriptors can go out of scope.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

mod hal;

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(target_arch = "arm")]
mod mailbox;

/// Exclusive ownership token for the PG26 Secure Engine mailbox.
pub struct Pg26Crypto {
    _private: (),
}

/// HAL access tied to the active hardware owner.
pub struct Pg26Machine<'a>(&'a Pg26Crypto);

/// Imported AES-128-GCM key material for [`Pg26Machine`], zeroized on drop.
pub struct Aes128GcmKey(Zeroizing<[u8; 16]>);

impl ZeroizeOnDrop for Aes128GcmKey {}

/// Incremental PG26 SHA-256 state. Cloning copies only the chaining state,
/// byte count, and partial block.
#[derive(Clone)]
pub struct Pg26Sha256 {
    state: [u8; 32],
    buffer: [u8; 64],
    total: u32,
    failed: Option<Pg26Error>,
}

impl Drop for Pg26Sha256 {
    fn drop(&mut self) {
        self.state.zeroize();
        self.buffer.zeroize();
    }
}

/// Fallible TRNG borrowing the claimed mailbox lifetime.
pub struct Pg26Rng<'a> {
    _owner: &'a Pg26Crypto,
}

/// Decoded adapter and Secure Engine failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pg26Error {
    /// No active [`Pg26Crypto`] token owns the mailbox (or running on a non-Arm host).
    NotClaimed,
    /// Another operation or owner currently holds the mailbox.
    Busy,
    /// A mailbox or TRNG failure disabled the adapter until [`Pg26Crypto::recover_after_board_reset`].
    Poisoned,
    /// Mailbox TX readiness timed out before submission.
    Timeout,
    /// Mailbox status reported a protocol error.
    MailboxProtocol,
    /// Secure Engine rejected an unsupported or malformed command.
    InvalidCommand,
    /// Secure Engine denied authorization for the operation.
    Authorization,
    /// Authentication or tag verification failed.
    Authentication,
    /// Secure Engine reported a DMA bus error.
    Bus,
    /// Secure Engine reported an internal error.
    Internal,
    /// Secure Engine reported a cryptographic error.
    Crypto,
    /// Secure Engine rejected an invalid command parameter.
    InvalidParameter,
    /// Secure Engine is not initialized.
    NotInitialized,
    /// Secure Engine aborted the command.
    Aborted,
    /// Input or output length is outside the supported range.
    InvalidLength,
    /// Peer public key is invalid or yields an all-zero shared secret.
    InvalidPeer,
    /// Continuous TRNG health test detected repeated consecutive 32-bit words.
    EntropyHealth,
    /// Unrecognized Secure Engine response code.
    UnknownResponse(u32),
}

impl core::fmt::Display for Pg26Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PG26 Secure Engine failure: {self:?}")
    }
}

impl core::error::Error for Pg26Error {}

static CLAIMED: AtomicBool = AtomicBool::new(false);
static BUSY: AtomicBool = AtomicBool::new(false);
static POISONED: AtomicBool = AtomicBool::new(false);
// The TRNG stream outlives individual claims. Access its history only
// during an exclusive mailbox operation or an exclusive board reset.
static ENTROPY_SEEN: AtomicBool = AtomicBool::new(false);
static PREVIOUS_ENTROPY: AtomicU32 = AtomicU32::new(0);
static LAST_ERROR: AtomicU8 = AtomicU8::new(0);
static LAST_UNKNOWN_RESPONSE: AtomicU32 = AtomicU32::new(0);

impl Pg26Crypto {
    fn reserve() -> Result<Self, Pg26Error> {
        CLAIMED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| Pg26Error::Busy)?;
        Ok(Self { _private: () })
    }

    /// Claim the Secure Engine mailbox and probe it with SHA-256.
    ///
    /// # Safety
    ///
    /// Enable the mailbox clock and grant Secure access to `SEMAILBOX_S_HOST`.
    /// Keep the stack and all buffers accessible to SE DMA. Exclude other
    /// mailbox users, including interrupt handlers, until this token is dropped.
    pub unsafe fn claim_after_board_init() -> Result<Self, Pg26Error> {
        let owner = Self::reserve()?;
        with_hardware(|hardware| hardware.probe())?;
        Ok(owner)
    }

    /// Clear poison and TRNG history after a board reset. Returns
    /// [`Pg26Error::Busy`] while any previous owner is still live.
    ///
    /// # Safety
    ///
    /// The board must have reset the host, SE and TRNG, with no pending DMA.
    /// Drop the old owner before recovery. No external user may access the SE.
    pub unsafe fn recover_after_board_reset() -> Result<(), Pg26Error> {
        let _exclusive = Self::reserve()?;
        ENTROPY_SEEN.store(false, Ordering::Relaxed);
        PREVIOUS_ENTROPY.store(0, Ordering::Relaxed);
        POISONED.store(false, Ordering::Release);
        Ok(())
    }

    /// Borrow the machine alongside a separate entropy source from [`Self::rng`].
    pub fn machine(&self) -> Pg26Machine<'_> {
        Pg26Machine(self)
    }

    /// Borrow the TRNG tied to this mailbox owner.
    pub fn rng(&self) -> Pg26Rng<'_> {
        Pg26Rng { _owner: self }
    }

    /// One-shot hardware SHA-256 digest.
    pub fn sha256(&self, message: &[u8]) -> Result<[u8; 32], Pg26Error> {
        diagnosed(|| {
            let mut output = Zeroizing::new([0u8; 32]);
            with_hardware(|hardware| hardware.sha256(message, &mut output))?;
            Ok(*output)
        })
    }

    /// One-shot hardware HMAC-SHA256.
    pub fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> Result<[u8; 32], Pg26Error> {
        diagnosed(|| {
            let mut out = Zeroizing::new([0; 32]);
            hmac(key, &[message], &mut out)?;
            Ok(*out)
        })
    }

    /// One-shot HKDF-SHA256 (extract and expand).
    pub fn hkdf_sha256(
        &self,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        output: &mut [u8],
    ) -> Result<(), Pg26Error> {
        diagnosed(|| {
            let mut prk = Zeroizing::new([0; 32]);
            extract(salt, ikm, &mut prk).inspect_err(|_| output.zeroize())?;
            expand(&prk, info, output)
        })
    }
}

impl Drop for Pg26Crypto {
    fn drop(&mut self) {
        CLAIMED.store(false, Ordering::Release);
    }
}

/// Wrapped P-256 private material. The 60-byte blob is the 32-byte scalar
/// encrypted and authenticated under the device PUF key plus the SE's 28-byte
/// wrapping overhead. It is unusable off-device and wiped on every drop path.
pub struct WrappedP256Secret(Zeroizing<[u8; 60]>);

impl Zeroize for WrappedP256Secret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for WrappedP256Secret {}

impl Default for Pg26Sha256 {
    fn default() -> Self {
        Self {
            state: [
                0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85, 0x3c, 0x6e, 0xf3, 0x72, 0xa5, 0x4f,
                0xf5, 0x3a, 0x51, 0x0e, 0x52, 0x7f, 0x9b, 0x05, 0x68, 0x8c, 0x1f, 0x83, 0xd9, 0xab,
                0x5b, 0xe0, 0xcd, 0x19,
            ],
            buffer: [0; 64],
            total: 0,
            failed: None,
        }
    }
}

impl Pg26Sha256 {
    fn update(&mut self, mut data: &[u8]) {
        if self.failed.is_some() || data.is_empty() {
            return;
        }
        let Some(new_total) = u32::try_from(data.len())
            .ok()
            .and_then(|len| self.total.checked_add(len))
        else {
            self.failed = Some(Pg26Error::InvalidLength);
            return;
        };
        let pending = self.total as usize & 63;
        if pending != 0 {
            let take = (64 - pending).min(data.len());
            self.buffer[pending..pending + take].copy_from_slice(&data[..take]);
            data = &data[take..];
            if pending + take == 64
                && let Err(error) =
                    with_hardware(|hardware| hardware.sha256_update(&mut self.state, &self.buffer))
            {
                self.failed = Some(error);
                return;
            }
        }
        let blocks = data.len() & !63;
        if blocks != 0 {
            if let Err(error) =
                with_hardware(|hardware| hardware.sha256_update(&mut self.state, &data[..blocks]))
            {
                self.failed = Some(error);
                return;
            }
            data = &data[blocks..];
        }
        self.buffer[..data.len()].copy_from_slice(data);
        self.total = new_total;
    }

    fn snapshot(&self) -> Result<[u8; 32], Pg26Error> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let mut output = [0u8; 32];
        let tail = &self.buffer[..self.total as usize & 63];
        with_hardware(|hardware| {
            hardware.sha256_finish(&self.state, tail, self.total, &mut output)
        })?;
        Ok(output)
    }
}

impl rand_core::TryRng for Pg26Rng<'_> {
    type Error = Pg26Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = Zeroizing::new([0u8; 4]);
        self.try_fill_bytes(&mut bytes[..])?;
        Ok(u32::from_le_bytes(*bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = Zeroizing::new([0u8; 8]);
        self.try_fill_bytes(&mut bytes[..])?;
        Ok(u64::from_le_bytes(*bytes))
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
        if output.is_empty() {
            return Ok(());
        }
        with_hardware(|hw| {
            // A failed command can leave an unknown number of words consumed.
            // Never resume the continuous test from a partial history.
            let result = fill_entropy(hw, output);
            if result.is_err() {
                POISONED.store(true, Ordering::Release);
            }
            result
        })
        .inspect_err(|_| output.zeroize())
    }
}

impl rand_core::TryCryptoRng for Pg26Rng<'_> {}

fn fill_entropy(hw: &mut Hardware, output: &mut [u8]) -> Result<(), Pg26Error> {
    let (whole, tail) = output.split_at_mut(output.len() & !3);
    if !whole.is_empty() {
        hw.random(whole)?;
        for word in whole.as_chunks::<4>().0 {
            accept_entropy_word(u32::from_le_bytes(*word))?;
        }
    }
    if !tail.is_empty() {
        let mut word = Zeroizing::new([0u8; 4]);
        hw.random(&mut word[..])?;
        accept_entropy_word(u32::from_le_bytes(*word))?;
        tail.copy_from_slice(&word[..tail.len()]);
    }
    Ok(())
}

fn accept_entropy_word(word: u32) -> Result<(), Pg26Error> {
    let previous = PREVIOUS_ENTROPY.swap(word, Ordering::Relaxed);
    if ENTROPY_SEEN.swap(true, Ordering::Relaxed) && previous == word {
        return Err(Pg26Error::EntropyHealth);
    }
    Ok(())
}

fn extract(salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), Pg26Error> {
    hmac(salt, &[ikm], prk).inspect_err(|_| prk.zeroize())
}

fn expand(prk: &[u8; 32], info: &[u8], output: &mut [u8]) -> Result<(), Pg26Error> {
    expand_with(prk, info, output, hmac)
}

fn expand_with(
    prk: &[u8; 32],
    info: &[u8],
    output: &mut [u8],
    mut mac: impl FnMut(&[u8], &[&[u8]], &mut [u8; 32]) -> Result<(), Pg26Error>,
) -> Result<(), Pg26Error> {
    if output.len() > 255 * 32 {
        output.zeroize();
        return Err(Pg26Error::InvalidLength);
    }
    // Only the last block can be partial. Use completed output as T(i-1)
    // and keep the full current block in one wiping buffer.
    let mut block = Zeroizing::new([0; 32]);
    for start in (0..output.len()).step_by(32) {
        let counter = [(start / 32 + 1) as u8];
        let previous = &output[start.saturating_sub(32)..start];
        if let Err(error) = mac(prk, &[previous, info, &counter], &mut block) {
            output.zeroize();
            return Err(error);
        }
        let len = (output.len() - start).min(32);
        output[start..start + len].copy_from_slice(&block[..len]);
    }
    Ok(())
}

fn hmac(key: &[u8], parts: &[&[u8]], output: &mut [u8; 32]) -> Result<(), Pg26Error> {
    with_hardware(|hardware| {
        // RFC 2104 normalizes long keys before the SE key descriptor is built.
        let mut reduced = Zeroizing::new([0; 32]);
        let key = if key.len() > 64 {
            hardware.sha256(key, &mut reduced)?;
            &reduced[..]
        } else if key.is_empty() {
            &reduced[..]
        } else {
            key
        };
        hardware.hmac_sha256_parts(key, parts, output)
    })
}

fn diagnosed<T>(operation: impl FnOnce() -> Result<T, Pg26Error>) -> Result<T, Pg26Error> {
    let result = operation();
    match &result {
        Ok(_) => LAST_ERROR.store(0, Ordering::Release),
        Err(error) => {
            record_pg26_error(*error);
        }
    }
    result
}

/// Global diagnostic for the last HAL or one-shot crypto operation.
///
/// Success clears it. Other callers may overwrite it, so prefer the operation's
/// typed result. RNG and ownership management are independent.
pub fn last_error() -> Option<Pg26Error> {
    match LAST_ERROR.load(Ordering::Acquire) {
        1 => Some(Pg26Error::NotClaimed),
        2 => Some(Pg26Error::Busy),
        3 => Some(Pg26Error::Poisoned),
        4 => Some(Pg26Error::Timeout),
        5 => Some(Pg26Error::MailboxProtocol),
        6 => Some(Pg26Error::InvalidCommand),
        7 => Some(Pg26Error::Authorization),
        8 => Some(Pg26Error::Authentication),
        9 => Some(Pg26Error::Bus),
        10 => Some(Pg26Error::Internal),
        11 => Some(Pg26Error::Crypto),
        12 => Some(Pg26Error::InvalidParameter),
        13 => Some(Pg26Error::NotInitialized),
        14 => Some(Pg26Error::Aborted),
        15 => Some(Pg26Error::InvalidLength),
        16 => Some(Pg26Error::InvalidPeer),
        17 => Some(Pg26Error::EntropyHealth),
        18 => Some(Pg26Error::UnknownResponse(
            LAST_UNKNOWN_RESPONSE.load(Ordering::Acquire),
        )),
        _ => None,
    }
}

fn record_pg26_error(error: Pg26Error) {
    if let Pg26Error::UnknownResponse(response) = error {
        LAST_UNKNOWN_RESPONSE.store(response, Ordering::Relaxed);
    }
    let code = match error {
        Pg26Error::NotClaimed => 1,
        Pg26Error::Busy => 2,
        Pg26Error::Poisoned => 3,
        Pg26Error::Timeout => 4,
        Pg26Error::MailboxProtocol => 5,
        Pg26Error::InvalidCommand => 6,
        Pg26Error::Authorization => 7,
        Pg26Error::Authentication => 8,
        Pg26Error::Bus => 9,
        Pg26Error::Internal => 10,
        Pg26Error::Crypto => 11,
        Pg26Error::InvalidParameter => 12,
        Pg26Error::NotInitialized => 13,
        Pg26Error::Aborted => 14,
        Pg26Error::InvalidLength => 15,
        Pg26Error::InvalidPeer => 16,
        Pg26Error::EntropyHealth => 17,
        Pg26Error::UnknownResponse(_) => 18,
    };
    LAST_ERROR.store(code, Ordering::Release);
}

struct Hardware;

#[cfg(not(target_arch = "arm"))]
impl Hardware {
    fn probe(&mut self) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn random(&mut self, _output: &mut [u8]) -> Result<(), Pg26Error> {
        #[cfg(test)]
        return tests::random(_output);
        #[cfg(not(test))]
        Err(Pg26Error::NotClaimed)
    }
    fn sha256(&mut self, _message: &[u8], _output: &mut [u8; 32]) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn sha256_update(&mut self, _state: &mut [u8; 32], _blocks: &[u8]) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn sha256_finish(
        &mut self,
        _state: &[u8; 32],
        _tail: &[u8],
        _total: u32,
        _output: &mut [u8; 32],
    ) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn hmac_sha256_parts(
        &mut self,
        _key: &[u8],
        _parts: &[&[u8]],
        _output: &mut [u8; 32],
    ) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn gcm_encrypt(
        &mut self,
        _key: &[u8; 16],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _data: &mut [u8],
        _tag: &mut [u8; 16],
    ) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn gcm_decrypt(
        &mut self,
        _key: &[u8; 16],
        _nonce: &[u8; 12],
        _aad: &[u8],
        _data: &mut [u8],
        _tag: &[u8; 16],
    ) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn generate_p256_wrapped(&mut self, _output: &mut [u8; 60]) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn p256_public(
        &mut self,
        _wrapped: &[u8; 60],
        _output: &mut [u8; 64],
    ) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn p256_ecdh(
        &mut self,
        _wrapped: &[u8; 60],
        _peer: &[u8; 64],
        _output: &mut [u8; 64],
    ) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
}

fn with_hardware<T>(f: impl FnOnce(&mut Hardware) -> Result<T, Pg26Error>) -> Result<T, Pg26Error> {
    if !CLAIMED.load(Ordering::Acquire) {
        return Err(Pg26Error::NotClaimed);
    }
    BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| Pg26Error::Busy)?;
    // Check poison under the same lock that publishes it on failure.
    let result = if POISONED.load(Ordering::Acquire) {
        Err(Pg26Error::Poisoned)
    } else {
        f(&mut Hardware)
    };
    if matches!(
        &result,
        Err(Pg26Error::Timeout | Pg26Error::MailboxProtocol)
    ) {
        POISONED.store(true, Ordering::Release);
    }
    BUSY.store(false, Ordering::Release);
    result
}

#[cfg(test)]
mod tests;
