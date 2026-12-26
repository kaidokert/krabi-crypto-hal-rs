//! Direct-register Silicon Labs EFM32PG26 Secure Engine adapter.
//!
//! Board code owns SEMAILBOX clocking, TrustZone attribution, interrupt policy,
//! and linker placement. After those prerequisites are established it may
//! claim [`Pg26Crypto`]. This crate serializes the mailbox, bounds every wait,
//! decodes SE responses, and clears software-held secrets and failed outputs.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

mod hal;

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(target_arch = "arm")]
mod raw;

/// Exclusive ownership token for the PG26 Secure Engine mailbox.
pub struct Pg26Crypto {
    entropy_seen: AtomicBool,
    previous_entropy: AtomicU32,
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
    owner: &'a Pg26Crypto,
}

/// Decoded adapter and Secure Engine failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pg26Error {
    /// No active [`Pg26Crypto`] token owns the mailbox (or running on a non-Arm host).
    NotClaimed,
    /// Another operation or owner currently holds the mailbox.
    Busy,
    /// An earlier timeout poisoned the adapter until [`Pg26Crypto::recover_after_board_reset`].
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
static LAST_ERROR: AtomicU8 = AtomicU8::new(0);
static LAST_UNKNOWN_RESPONSE: AtomicU32 = AtomicU32::new(0);

impl Pg26Crypto {
    /// Claim SEMAILBOX after board code enabled its clock and established the
    /// intended Secure/Non-secure attribution.
    ///
    /// # Safety
    ///
    /// No other firmware, interrupt handler, ROM service, or core may access
    /// SEMAILBOX until this token is dropped.
    pub unsafe fn claim_after_board_init() -> Result<Self, Pg26Error> {
        if POISONED.load(Ordering::Acquire) {
            return Err(Pg26Error::Poisoned);
        }
        CLAIMED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .map_err(|_| Pg26Error::Busy)?;
        let owner = Self {
            entropy_seen: AtomicBool::new(false),
            previous_entropy: AtomicU32::new(0),
        };
        if let Err(error) = with_hardware(|hardware| hardware.probe()) {
            CLAIMED.store(false, Ordering::Release);
            return Err(error);
        }
        Ok(owner)
    }

    /// Clear the adapter poison only after the board has reset the host and SE
    /// command context, and no pre-reset DMA descriptor can remain live.
    ///
    /// # Safety
    ///
    /// The caller must establish that reset boundary and exclusive mailbox
    /// ownership before another claim.
    pub unsafe fn recover_after_board_reset() {
        BUSY.store(false, Ordering::Release);
        CLAIMED.store(false, Ordering::Release);
        POISONED.store(false, Ordering::Release);
    }

    /// Borrow the machine alongside a separate entropy source from [`Self::rng`].
    pub fn machine(&self) -> Pg26Machine<'_> {
        Pg26Machine(self)
    }

    /// Borrow the TRNG tied to this mailbox owner.
    pub fn rng(&self) -> Pg26Rng<'_> {
        Pg26Rng { owner: self }
    }

    /// One-shot hardware SHA-256 digest.
    pub fn sha256(&self, message: &[u8]) -> Result<[u8; 32], Pg26Error> {
        let mut output = Zeroizing::new([0u8; 32]);
        with_hardware(|hardware| hardware.sha256(message, &mut output))?;
        Ok(*output)
    }

    /// One-shot hardware HMAC-SHA256.
    pub fn hmac_sha256(&self, key: &[u8], message: &[u8]) -> Result<[u8; 32], Pg26Error> {
        let mut out = Zeroizing::new([0; 32]);
        hmac(key, &[message], &mut out)?;
        Ok(*out)
    }

    /// One-shot HKDF-SHA256 (extract and expand).
    pub fn hkdf_sha256(
        &self,
        salt: &[u8],
        ikm: &[u8],
        info: &[u8],
        output: &mut [u8],
    ) -> Result<(), Pg26Error> {
        let mut prk = Zeroizing::new([0; 32]);
        extract(salt, ikm, &mut prk)?;
        expand(&prk, info, output)
    }
}

impl Drop for Pg26Crypto {
    fn drop(&mut self) {
        self.previous_entropy.store(0, Ordering::Release);
        self.entropy_seen.store(false, Ordering::Release);
        CLAIMED.store(false, Ordering::Release);
    }
}

/// Wrapped P-256 private material. The 60-byte blob is the 32-byte scalar
/// encrypted and authenticated under the device PUF key plus the SE's 28-byte
/// wrapping overhead. It is unusable off-device and wiped on every drop path.
pub struct WrappedP256Secret(Zeroizing<[u8; 60]>);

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
        let mut bytes = [0u8; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, output: &mut [u8]) -> Result<(), Self::Error> {
        let aligned = output.len() & !3;
        let mut final_word = Zeroizing::new([0u8; 4]);
        if let Err(error) = with_hardware(|hardware| {
            hardware.random(&mut output[..aligned])?;
            if aligned != output.len() {
                hardware.random(&mut final_word[..])?;
            }
            Ok(())
        }) {
            output.zeroize();
            return Err(error);
        }
        for chunk in output[..aligned].as_chunks::<4>().0 {
            let word = u32::from_le_bytes(*chunk);
            if let Err(error) = accept_entropy_word(self.owner, word) {
                output.zeroize();
                return Err(error);
            }
        }
        if aligned != output.len() {
            let remainder = output.len() - aligned;
            if let Err(error) = accept_entropy_word(self.owner, u32::from_le_bytes(*final_word)) {
                output.zeroize();
                return Err(error);
            }
            output[aligned..].copy_from_slice(&final_word[..remainder]);
        }
        Ok(())
    }
}

impl rand_core::TryCryptoRng for Pg26Rng<'_> {}

fn accept_entropy_word(owner: &Pg26Crypto, word: u32) -> Result<(), Pg26Error> {
    let previous = owner.previous_entropy.swap(word, Ordering::AcqRel);
    if owner.entropy_seen.swap(true, Ordering::AcqRel) && previous == word {
        Err(Pg26Error::EntropyHealth)
    } else {
        Ok(())
    }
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

/// Global diagnostic for the last HAL crypto operation.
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

trait Engine {
    fn probe(&mut self) -> Result<(), Pg26Error>;
    fn random(&mut self, output: &mut [u8]) -> Result<(), Pg26Error>;
    fn sha256(&mut self, message: &[u8], output: &mut [u8; 32]) -> Result<(), Pg26Error>;
    fn sha256_update(&mut self, state: &mut [u8; 32], blocks: &[u8]) -> Result<(), Pg26Error>;
    fn sha256_finish(
        &mut self,
        state: &[u8; 32],
        tail: &[u8],
        total: u32,
        output: &mut [u8; 32],
    ) -> Result<(), Pg26Error>;
    fn hmac_sha256_parts(
        &mut self,
        key: &[u8],
        parts: &[&[u8]],
        output: &mut [u8; 32],
    ) -> Result<(), Pg26Error>;
    fn gcm_encrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), Pg26Error>;
    fn gcm_decrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Pg26Error>;
    fn generate_p256_wrapped(&mut self, output: &mut [u8; 60]) -> Result<(), Pg26Error>;
    fn p256_public(&mut self, wrapped: &[u8; 60], output: &mut [u8; 64]) -> Result<(), Pg26Error>;
    fn p256_ecdh(
        &mut self,
        wrapped: &[u8; 60],
        peer: &[u8; 64],
        output: &mut [u8; 64],
    ) -> Result<(), Pg26Error>;
}

struct Hardware;

#[cfg(target_arch = "arm")]
impl Engine for Hardware {
    fn probe(&mut self) -> Result<(), Pg26Error> {
        raw::probe_mailbox()
    }
    fn random(&mut self, output: &mut [u8]) -> Result<(), Pg26Error> {
        raw::random(output)
    }
    fn sha256(&mut self, message: &[u8], output: &mut [u8; 32]) -> Result<(), Pg26Error> {
        raw::sha256(message, output)
    }
    fn sha256_update(&mut self, state: &mut [u8; 32], blocks: &[u8]) -> Result<(), Pg26Error> {
        raw::sha256_update(state, blocks)
    }
    fn sha256_finish(
        &mut self,
        state: &[u8; 32],
        tail: &[u8],
        total: u32,
        output: &mut [u8; 32],
    ) -> Result<(), Pg26Error> {
        raw::sha256_finish(state, tail, total, output)
    }
    fn hmac_sha256_parts(
        &mut self,
        key: &[u8],
        parts: &[&[u8]],
        output: &mut [u8; 32],
    ) -> Result<(), Pg26Error> {
        raw::hmac_sha256_parts(key, parts, output)
    }
    fn gcm_encrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), Pg26Error> {
        raw::gcm_encrypt(key, nonce, aad, data, tag)
    }
    fn gcm_decrypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), Pg26Error> {
        raw::gcm_decrypt(key, nonce, aad, data, tag)
    }
    fn generate_p256_wrapped(&mut self, output: &mut [u8; 60]) -> Result<(), Pg26Error> {
        raw::generate_p256_wrapped(output)
    }
    fn p256_public(&mut self, wrapped: &[u8; 60], output: &mut [u8; 64]) -> Result<(), Pg26Error> {
        raw::p256_public(wrapped, output)
    }
    fn p256_ecdh(
        &mut self,
        wrapped: &[u8; 60],
        peer: &[u8; 64],
        output: &mut [u8; 64],
    ) -> Result<(), Pg26Error> {
        raw::p256_ecdh(wrapped, peer, output)
    }
}

#[cfg(not(target_arch = "arm"))]
impl Engine for Hardware {
    fn probe(&mut self) -> Result<(), Pg26Error> {
        Err(Pg26Error::NotClaimed)
    }
    fn random(&mut self, _output: &mut [u8]) -> Result<(), Pg26Error> {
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

#[cfg(target_arch = "arm")]
fn with_hardware<T>(f: impl FnOnce(&mut Hardware) -> Result<T, Pg26Error>) -> Result<T, Pg26Error> {
    if POISONED.load(Ordering::Acquire) {
        return Err(Pg26Error::Poisoned);
    }
    if !CLAIMED.load(Ordering::Acquire) {
        return Err(Pg26Error::NotClaimed);
    }
    BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .map_err(|_| Pg26Error::Busy)?;
    let mut hardware = Hardware;
    let result = f(&mut hardware);
    if matches!(&result, Err(Pg26Error::Timeout)) {
        POISONED.store(true, Ordering::Release);
    }
    BUSY.store(false, Ordering::Release);
    result
}

#[cfg(not(target_arch = "arm"))]
fn with_hardware<T>(
    _f: impl FnOnce(&mut Hardware) -> Result<T, Pg26Error>,
) -> Result<T, Pg26Error> {
    Err(Pg26Error::NotClaimed)
}

#[cfg(test)]
mod tests {
    use super::*;

    static TEST_BUSY: AtomicBool = AtomicBool::new(false);

    struct TestGuard;

    impl Drop for TestGuard {
        fn drop(&mut self) {
            TEST_BUSY.store(false, Ordering::Release);
        }
    }

    fn test_guard() -> TestGuard {
        while TEST_BUSY
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        TestGuard
    }

    #[test]
    fn host_refuses_unavailable_hardware() {
        let _guard = test_guard();
        unsafe { Pg26Crypto::recover_after_board_reset() };
        assert_eq!(
            unsafe { Pg26Crypto::claim_after_board_init() }.err(),
            Some(Pg26Error::NotClaimed)
        );
        assert!(!CLAIMED.load(Ordering::Acquire));
    }

    #[test]
    fn wrapped_secret_has_only_wrapped_storage() {
        assert_eq!(core::mem::size_of::<WrappedP256Secret>(), 60);
        assert!(core::mem::needs_drop::<WrappedP256Secret>());
    }

    #[test]
    fn machine_implements_hal_traits() {
        use krabi_crypto_hal::alg::{Aes128Gcm, P256, Sha256};
        use krabi_crypto_hal::{Aead, AeadImportKey, Hash, HashSnapshot, Hkdf, KeyExchange};
        fn check<T>()
        where
            T: Aead<Aes128Gcm>
                + AeadImportKey<Aes128Gcm>
                + Hash<Sha256>
                + HashSnapshot<Sha256>
                + Hkdf<Sha256>
                + KeyExchange<P256>,
        {
        }
        check::<Pg26Machine<'_>>();
    }

    #[test]
    fn hash_length_overflow_is_sticky() {
        let mut state = Pg26Sha256 {
            total: u32::MAX,
            ..Default::default()
        };
        state.update(&[0]);
        assert_eq!(state.snapshot(), Err(Pg26Error::InvalidLength));
    }

    #[test]
    fn hkdf_empty_output_is_noop_and_error_wipes_partial_output() {
        let owner = Pg26Crypto {
            entropy_seen: AtomicBool::new(false),
            previous_entropy: AtomicU32::new(0),
        };
        let mut machine = owner.machine();
        use krabi_crypto_hal::Hkdf;
        assert_eq!(machine.expand(&[0; 32], b"", &mut []), Ok(()));
        core::mem::forget(owner);

        let mut out = [0xa5; 48];
        let result = expand_with(&[0; 32], b"", &mut out, |_, parts, block| {
            if !parts[0].is_empty() {
                assert_eq!(parts[0], &[0x42; 32]);
                return Err(Pg26Error::Internal);
            }
            block.fill(0x42);
            Ok(())
        });
        assert_eq!(result, Err(Pg26Error::Internal));
        assert_eq!(out, [0; 48]);
    }

    #[test]
    fn transcript_hash_retains_sticky_hardware_failure() {
        let _guard = test_guard();
        unsafe { Pg26Crypto::recover_after_board_reset() };
        use krabi_crypto_hal::{Hash, HashSnapshot};
        let owner = Pg26Crypto {
            entropy_seen: AtomicBool::new(false),
            previous_entropy: AtomicU32::new(0),
        };
        let mut machine = owner.machine();
        let mut state = machine.init().unwrap();
        let expected = Err(Pg26Error::NotClaimed);
        assert_eq!(machine.update(&mut state, &[0xa5; 64]), expected);
        assert_eq!(machine.update(&mut state, b""), expected);
        assert_eq!(machine.snapshot(&state, &mut [0; 32]), expected);
        assert_eq!(machine.finalize(state, &mut [0; 32]), expected);
        assert_eq!(last_error(), Some(Pg26Error::NotClaimed));
        machine.init().unwrap();
        assert_eq!(last_error(), None);
        use krabi_crypto_hal::Hkdf;
        let mut prk = [0xa5; 32];
        assert_eq!(machine.extract(b"salt", b"ikm", &mut prk), expected);
        assert_eq!(prk, [0; 32]);
        assert_eq!(last_error(), Some(Pg26Error::NotClaimed));
        core::mem::forget(owner);
    }

    #[test]
    fn unknown_response_diagnostic_retains_raw_code() {
        let _guard = test_guard();
        record_pg26_error(Pg26Error::UnknownResponse(0x000d_0000));
        assert_eq!(last_error(), Some(Pg26Error::UnknownResponse(0x000d_0000)));
    }

    #[test]
    fn entropy_health_state_covers_every_generated_word() {
        let owner = Pg26Crypto {
            entropy_seen: AtomicBool::new(false),
            previous_entropy: AtomicU32::new(0),
        };
        assert_eq!(accept_entropy_word(&owner, 0x1234_5678), Ok(()));
        assert_eq!(
            accept_entropy_word(&owner, 0x1234_5678),
            Err(Pg26Error::EntropyHealth)
        );
        core::mem::forget(owner);
    }
}
