//! Infineon PSoC Edge E84 hardware cryptography adapter.
//!
//! Board code owns `CRYPTO` clocking, TrustZone attribution, interrupt policy,
//! and placing the `.pse84_crypto_dma` section in DMA-accessible SRAM. Once
//! those are configured, claim [`Pse84Crypto`]. This crate serializes `CRYPTO`,
//! bounds hardware waits, resets the engine on failure, and clears its register
//! file after each operation. A TRNG failure disables hardware operations
//! across claims until [`Pse84Crypto::recover_after_board_reset`].
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

mod hal;
#[cfg(any(target_arch = "arm", test))]
mod instruction;

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[cfg(target_arch = "arm")]
mod raw;

/// Exclusive lifetime token for the E84 `CRYPTO` peripheral.
pub struct Pse84Crypto {
    _private: (),
}

/// HAL access sharing the owner's serialized engine with its RNG.
pub struct Pse84Machine<'a> {
    _owner: &'a Pse84Crypto,
}

/// Imported AES-128-GCM key material for [`Pse84Machine`], zeroized on drop.
pub struct Aes128GcmKey(Zeroizing<[u8; 16]>);

impl ZeroizeOnDrop for Aes128GcmKey {}

/// Opaque AES-128 block key, zeroized on drop.
pub struct Aes128BlockKey(Zeroizing<[u8; 16]>);

impl ZeroizeOnDrop for Aes128BlockKey {}

/// Fallible true-random generator borrowing the exclusive `CRYPTO` token.
pub struct Pse84Rng<'a> {
    _owner: &'a Pse84Crypto,
}

/// Decoded adapter and `CRYPTO` peripheral failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pse84CryptoError {
    /// No active [`Pse84Crypto`] token owns the peripheral (or running on a non-Arm host).
    NotClaimed,
    /// Another operation or owner currently holds the peripheral.
    Busy,
    /// Hardware FIFO or completion poll timed out.
    Timeout,
    /// `CRYPTO` reported an error interrupt or hardware fault.
    Hardware,
    /// TRNG health monitor or continuous repetition test failed.
    EntropyHealth,
    /// Input or output length is outside the supported range.
    InvalidLength,
    /// Authenticated decryption failed, regardless of the underlying cause.
    OpenFailed,
    /// A TRNG failure disabled the peripheral until trusted board recovery.
    Poisoned,
}

impl core::fmt::Display for Pse84CryptoError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PSoC E84 CRYPTO failure: {self:?}")
    }
}

impl core::error::Error for Pse84CryptoError {}

static CLAIMED: AtomicBool = AtomicBool::new(false);
static BUSY: AtomicBool = AtomicBool::new(false);
// The entropy stream belongs to the device, across token lifetimes.
// Access under BUSY, or exclusively during board recovery.
static POISONED: AtomicBool = AtomicBool::new(false);
static ENTROPY_SEEN: AtomicBool = AtomicBool::new(false);
static PREVIOUS_ENTROPY: AtomicU32 = AtomicU32::new(0);
static LAST_ERROR: AtomicU8 = AtomicU8::new(0);

type SecretBlock = Zeroizing<[u8; 16]>;

impl Pse84Crypto {
    /// Claims `CRYPTO` after board code has enabled its clock and established
    /// the intended security attribution.
    ///
    /// # Safety
    ///
    /// No firmware, interrupt handler, ROM service, or other core may access
    /// `CRYPTO` for the returned token's lifetime.
    pub unsafe fn claim_after_board_init() -> Result<Self, Pse84CryptoError> {
        CLAIMED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| Pse84CryptoError::Busy)?;
        Ok(Self { _private: () })
    }

    /// Clear the latched TRNG fault and continuous-test history.
    ///
    /// # Safety
    ///
    /// Board code must have reset CRYPTO and the TRNG, stopped all DMA,
    /// and excluded other cores and interrupt handlers from the peripheral.
    pub unsafe fn recover_after_board_reset() -> Result<(), Pse84CryptoError> {
        CLAIMED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map_err(|_| Pse84CryptoError::Busy)?;
        PREVIOUS_ENTROPY.store(0, Ordering::Relaxed);
        ENTROPY_SEEN.store(false, Ordering::Relaxed);
        POISONED.store(false, Ordering::Relaxed);
        CLAIMED.store(false, Ordering::Release);
        Ok(())
    }

    /// Borrows the HAL machine tied to this peripheral ownership period.
    pub fn machine(&self) -> Pse84Machine<'_> {
        Pse84Machine { _owner: self }
    }

    /// Borrows the TRNG tied to this peripheral ownership period.
    pub fn rng(&self) -> Pse84Rng<'_> {
        Pse84Rng { _owner: self }
    }
}

impl Drop for Pse84Crypto {
    fn drop(&mut self) {
        // Every machine and RNG borrows this token. Exclusive access to it
        // rules out live operations. Keep replacement claims out through reset.
        #[cfg(target_arch = "arm")]
        raw::force_reset();
        CLAIMED.store(false, Ordering::Release);
    }
}

impl rand_core::TryRng for Pse84Rng<'_> {
    type Error = Pse84CryptoError;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        with_engine(Diagnostic::Rng, |engine| engine.random_word())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = Zeroizing::new([0u8; 8]);
        self.try_fill_bytes(&mut bytes[..])?;
        Ok(u64::from_le_bytes(*bytes))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        if destination.is_empty() {
            return Ok(());
        }
        with_engine(Diagnostic::Rng, |engine| {
            for chunk in destination.chunks_mut(4) {
                let word = Zeroizing::new(engine.random_word()?.to_le_bytes());
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
            Ok(())
        })
        .inspect_err(|_| destination.zeroize())
    }
}

// Check every generated word including discarded startup samples. Also
// compare the released word to the last output across restarts of the TRNG.
#[cfg(any(target_arch = "arm", test))]
fn checked_word(
    warmup: bool,
    mut generate: impl FnMut() -> Result<u32, Pse84CryptoError>,
) -> Result<u32, Pse84CryptoError> {
    let last = ENTROPY_SEEN
        .load(Ordering::Relaxed)
        .then(|| PREVIOUS_ENTROPY.load(Ordering::Relaxed));
    let mut previous = last;
    if warmup {
        for _ in 0..15 {
            let word = generate()?;
            if previous == Some(word) {
                return Err(Pse84CryptoError::EntropyHealth);
            }
            previous = Some(word);
        }
    }
    let word = generate()?;
    if previous == Some(word) || last == Some(word) {
        return Err(Pse84CryptoError::EntropyHealth);
    }
    PREVIOUS_ENTROPY.store(word, Ordering::Relaxed);
    ENTROPY_SEEN.store(true, Ordering::Relaxed);
    Ok(word)
}

impl rand_core::TryCryptoRng for Pse84Rng<'_> {}

fn diagnosed<T>(
    operation: impl FnOnce() -> Result<T, Pse84CryptoError>,
) -> Result<T, Pse84CryptoError> {
    let result = operation();
    match &result {
        Ok(_) => LAST_ERROR.store(0, Ordering::Release),
        Err(error) => {
            record_error(*error);
        }
    }
    result
}

/// Global diagnostic for the last HAL crypto operation.
///
/// Every failed authenticated decryption reports [`Pse84CryptoError::OpenFailed`].
/// Success (including an empty block request) clears it. Other callers may overwrite it, so prefer the operation's
/// typed result. RNG and ownership management are independent.
pub fn last_error() -> Option<Pse84CryptoError> {
    match LAST_ERROR.load(Ordering::Acquire) {
        1 => Some(Pse84CryptoError::NotClaimed),
        2 => Some(Pse84CryptoError::Busy),
        3 => Some(Pse84CryptoError::Timeout),
        4 => Some(Pse84CryptoError::Hardware),
        5 => Some(Pse84CryptoError::EntropyHealth),
        6 => Some(Pse84CryptoError::InvalidLength),
        7 => Some(Pse84CryptoError::OpenFailed),
        8 => Some(Pse84CryptoError::Poisoned),
        _ => None,
    }
}

fn record_error(error: Pse84CryptoError) {
    let code = match error {
        Pse84CryptoError::NotClaimed => 1,
        Pse84CryptoError::Busy => 2,
        Pse84CryptoError::Timeout => 3,
        Pse84CryptoError::Hardware => 4,
        Pse84CryptoError::EntropyHealth => 5,
        Pse84CryptoError::InvalidLength => 6,
        Pse84CryptoError::OpenFailed => 7,
        Pse84CryptoError::Poisoned => 8,
    };
    LAST_ERROR.store(code, Ordering::Release);
}

trait Engine {
    fn encrypt_block(
        &mut self,
        key: &[u8; 16],
        block: &[u8; 16],
    ) -> Result<[u8; 16], Pse84CryptoError>;

    fn random_word(&mut self) -> Result<u32, Pse84CryptoError> {
        Err(Pse84CryptoError::Hardware)
    }
}

#[cfg(target_arch = "arm")]
type Backend = raw::Hardware;
#[cfg(not(target_arch = "arm"))]
type Backend = HostUnavailable;

#[derive(Clone, Copy)]
enum Diagnostic {
    Rng,
    Open,
    Hal,
}

fn with_engine<T>(
    mode: Diagnostic,
    f: impl FnOnce(&mut Backend) -> Result<T, Pse84CryptoError>,
) -> Result<T, Pse84CryptoError> {
    serialized(mode, || run_engine(f))
}

fn serialized<T>(
    mode: Diagnostic,
    f: impl FnOnce() -> Result<T, Pse84CryptoError>,
) -> Result<T, Pse84CryptoError> {
    let acquired = BUSY
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok();
    let run = || {
        if !acquired {
            return Err(Pse84CryptoError::Busy);
        }
        if POISONED.load(Ordering::Relaxed) {
            return Err(Pse84CryptoError::Poisoned);
        }
        f().inspect_err(|error| {
            if matches!(mode, Diagnostic::Rng) || *error == Pse84CryptoError::EntropyHealth {
                POISONED.store(true, Ordering::Relaxed);
            }
        })
    };
    // Publish diagnostics before another engine operation can start.
    let result = match mode {
        Diagnostic::Rng => run(),
        Diagnostic::Open => diagnosed(|| run().map_err(|_| Pse84CryptoError::OpenFailed)),
        Diagnostic::Hal => diagnosed(run),
    };
    if acquired {
        BUSY.store(false, Ordering::Release);
    }
    result
}

#[cfg(target_arch = "arm")]
fn run_engine<T>(
    f: impl FnOnce(&mut Backend) -> Result<T, Pse84CryptoError>,
) -> Result<T, Pse84CryptoError> {
    match raw::Hardware::start() {
        Ok(mut hardware) => {
            let result = f(&mut hardware);
            let cleanup = hardware.finish();
            match (result, cleanup) {
                (_, Err(Pse84CryptoError::EntropyHealth)) => Err(Pse84CryptoError::EntropyHealth),
                (Err(error), _) | (Ok(_), Err(error)) => Err(error),
                (Ok(value), Ok(())) => Ok(value),
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(not(target_arch = "arm"))]
fn run_engine<T>(
    _f: impl FnOnce(&mut HostUnavailable) -> Result<T, Pse84CryptoError>,
) -> Result<T, Pse84CryptoError> {
    Err(Pse84CryptoError::NotClaimed)
}

#[cfg(not(target_arch = "arm"))]
struct HostUnavailable;

#[cfg(not(target_arch = "arm"))]
impl Engine for HostUnavailable {
    fn encrypt_block(&mut self, _: &[u8; 16], _: &[u8; 16]) -> Result<[u8; 16], Pse84CryptoError> {
        Err(Pse84CryptoError::NotClaimed)
    }
}

fn gcm_encrypt<E: Engine>(
    engine: &mut E,
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
) -> Result<[u8; 16], Pse84CryptoError> {
    let (h, tag_mask) = gcm_keys(engine, key, nonce)?;
    apply_ctr(engine, key, nonce, buffer)?;
    Ok(xor(*tag_mask, ghash(&h, aad, buffer)?))
}

fn gcm_decrypt<E: Engine>(
    engine: &mut E,
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buffer: &mut [u8],
    expected: &[u8; 16],
) -> Result<(), Pse84CryptoError> {
    let (h, tag_mask) = gcm_keys(engine, key, nonce)?;
    let actual = Zeroizing::new(xor(*tag_mask, ghash(&h, aad, buffer)?));
    if !bool::from(actual.ct_eq(expected)) {
        return Err(Pse84CryptoError::OpenFailed);
    }
    apply_ctr(engine, key, nonce, buffer)
}

fn gcm_keys<E: Engine>(
    engine: &mut E,
    key: &[u8; 16],
    nonce: &[u8; 12],
) -> Result<(SecretBlock, SecretBlock), Pse84CryptoError> {
    let h = Zeroizing::new(engine.encrypt_block(key, &[0; 16])?);
    let mut j0 = [0; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let tag_mask = Zeroizing::new(engine.encrypt_block(key, &j0)?);
    Ok((h, tag_mask))
}

fn apply_ctr<E: Engine>(
    engine: &mut E,
    key: &[u8; 16],
    nonce: &[u8; 12],
    buffer: &mut [u8],
) -> Result<(), Pse84CryptoError> {
    let blocks = buffer
        .len()
        .checked_add(15)
        .ok_or(Pse84CryptoError::InvalidLength)?
        / 16;
    if blocks > (u32::MAX - 1) as usize {
        return Err(Pse84CryptoError::InvalidLength);
    }
    for (index, chunk) in buffer.chunks_mut(16).enumerate() {
        let mut counter = [0; 16];
        counter[..12].copy_from_slice(nonce);
        counter[12..].copy_from_slice(&(index as u32 + 2).to_be_bytes());
        let stream = Zeroizing::new(engine.encrypt_block(key, &counter)?);
        for (byte, mask) in chunk.iter_mut().zip(stream.iter()) {
            *byte ^= *mask;
        }
    }
    Ok(())
}

fn ghash(h: &[u8; 16], aad: &[u8], text: &[u8]) -> Result<[u8; 16], Pse84CryptoError> {
    let aad_bits = u64::try_from(aad.len())
        .ok()
        .and_then(|length| length.checked_mul(8))
        .ok_or(Pse84CryptoError::InvalidLength)?;
    let text_bits = u64::try_from(text.len())
        .ok()
        .and_then(|length| length.checked_mul(8))
        .ok_or(Pse84CryptoError::InvalidLength)?;
    let mut y = [0; 16];
    ghash_bytes(&mut y, h, aad);
    ghash_bytes(&mut y, h, text);
    let mut lengths = [0; 16];
    lengths[..8].copy_from_slice(&aad_bits.to_be_bytes());
    lengths[8..].copy_from_slice(&text_bits.to_be_bytes());
    Ok(gf_mul(xor(y, lengths), h))
}

fn ghash_bytes(y: &mut [u8; 16], h: &[u8; 16], bytes: &[u8]) {
    for chunk in bytes.chunks(16) {
        let mut block = [0; 16];
        block[..chunk.len()].copy_from_slice(chunk);
        *y = gf_mul(xor(*y, block), h);
    }
}

fn gf_mul(x: [u8; 16], h: &[u8; 16]) -> [u8; 16] {
    let x = u128::from_be_bytes(x);
    let mut v = u128::from_be_bytes(*h);
    let mut z = 0u128;
    for bit in 0..128 {
        z ^= v & 0u128.wrapping_sub((x >> (127 - bit)) & 1);
        let low = v & 1;
        v >>= 1;
        v ^= 0xe100_0000_0000_0000_0000_0000_0000_0000u128 & 0u128.wrapping_sub(low);
    }
    v.zeroize();
    let product = z.to_be_bytes();
    z.zeroize();
    product
}

fn xor(mut left: [u8; 16], right: [u8; 16]) -> [u8; 16] {
    for (left, right) in left.iter_mut().zip(right) {
        *left ^= right;
    }
    left
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use aes::cipher::{BlockCipherEncrypt, KeyInit};

    struct SoftwareEngine;
    static STATE_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    impl Engine for SoftwareEngine {
        fn encrypt_block(
            &mut self,
            key: &[u8; 16],
            block: &[u8; 16],
        ) -> Result<[u8; 16], Pse84CryptoError> {
            let cipher = aes::Aes128::new(key.into());
            let mut output = (*block).into();
            cipher.encrypt_block(&mut output);
            Ok(output.into())
        }
    }

    #[test]
    fn nist_empty_and_single_block_vectors() {
        let mut engine = SoftwareEngine;
        let key = [0; 16];
        let nonce = [0; 12];
        let mut empty = [];
        assert_eq!(
            gcm_encrypt(&mut engine, &key, &nonce, b"", &mut empty).unwrap(),
            [
                0x58, 0xe2, 0xfc, 0xce, 0xfa, 0x7e, 0x30, 0x61, 0x36, 0x7f, 0x1d, 0x57, 0xa4, 0xe7,
                0x45, 0x5a
            ]
        );
        let mut block = [0; 16];
        let tag = gcm_encrypt(&mut engine, &key, &nonce, b"", &mut block).unwrap();
        assert_eq!(
            block,
            [
                0x03, 0x88, 0xda, 0xce, 0x60, 0xb6, 0xa3, 0x92, 0xf3, 0x28, 0xc2, 0xb9, 0x71, 0xb2,
                0xfe, 0x78
            ]
        );
        assert_eq!(
            tag,
            [
                0xab, 0x6e, 0x47, 0xd4, 0x2c, 0xec, 0x13, 0xbd, 0xf5, 0x3a, 0x67, 0xb2, 0x12, 0x57,
                0xbd, 0xdf
            ]
        );
        gcm_decrypt(&mut engine, &key, &nonce, b"", &mut block, &tag).unwrap();
        assert_eq!(block, [0; 16]);
    }

    #[test]
    fn varied_lengths_and_authentication_rejection() {
        let key = [0x42; 16];
        let nonce = [0x24; 12];
        for length in [0, 1, 15, 16, 17, 31, 32, 63, 257] {
            let mut plaintext = std::vec![0u8; length];
            for (index, byte) in plaintext.iter_mut().enumerate() {
                *byte = index as u8;
            }
            let mut encrypted = plaintext.clone();
            let tag = gcm_encrypt(
                &mut SoftwareEngine,
                &key,
                &nonce,
                b"non-block aad",
                &mut encrypted,
            )
            .unwrap();
            gcm_decrypt(
                &mut SoftwareEngine,
                &key,
                &nonce,
                b"non-block aad",
                &mut encrypted,
                &tag,
            )
            .unwrap();
            assert_eq!(encrypted, plaintext);
            let mut altered = tag;
            altered[7] ^= 1;
            assert_eq!(
                gcm_decrypt(
                    &mut SoftwareEngine,
                    &key,
                    &nonce,
                    b"non-block aad",
                    &mut encrypted,
                    &altered
                ),
                Err(Pse84CryptoError::OpenFailed)
            );
        }
    }

    #[test]
    fn unavailable_engine_wipes_aead_outputs_and_masks_open_errors() {
        use krabi_crypto_hal::{Aead, AeadImportKey};
        let _guard = STATE_TEST_LOCK.lock().unwrap();
        let owner = unsafe { Pse84Crypto::claim_after_board_init() }.unwrap();
        let mut machine = owner.machine();
        let key = machine.import_key(&[0; 16]).unwrap();
        let mut block = [0xa5; 16];
        let mut tag = [0x5a; 16];
        assert_eq!(
            machine.seal(&key, &[0; 12], b"", &mut block, &mut tag),
            Err(Pse84CryptoError::NotClaimed)
        );
        assert_eq!(block, [0; 16]);
        assert_eq!(tag, [0; 16]);
        assert_eq!(last_error(), Some(Pse84CryptoError::NotClaimed));
        block.fill(0xa5);
        assert!(machine.open(&key, &[0; 12], b"", &mut block, &tag).is_err());
        assert_eq!(block, [0; 16]);
        assert_eq!(last_error(), Some(Pse84CryptoError::OpenFailed));
        drop(owner);
    }

    #[test]
    fn unavailable_engine_wipes_all_hal_blocks_and_allows_empty() {
        use krabi_crypto_hal::{BlockCipherEnc, BlockImportKey};
        let _guard = STATE_TEST_LOCK.lock().unwrap();
        let owner = unsafe { Pse84Crypto::claim_after_board_init() }.unwrap();
        let mut machine = owner.machine();
        let key = machine.import_block_key(&[0; 16]).unwrap();
        assert_eq!(machine.encrypt_blocks(&key, &mut []), Ok(()));
        let mut blocks = [[0xa5; 16]; 2];
        assert_eq!(
            machine.encrypt_blocks(&key, &mut blocks),
            Err(Pse84CryptoError::NotClaimed)
        );
        assert_eq!(blocks, [[0; 16]; 2]);
        assert_eq!(last_error(), Some(Pse84CryptoError::NotClaimed));
        machine.encrypt_blocks(&key, &mut []).unwrap();
        assert_eq!(last_error(), None);
        drop(owner);
    }

    #[test]
    fn entropy_history_and_poison_survive_reclaim() {
        let _guard = STATE_TEST_LOCK.lock().unwrap();
        let token = unsafe { Pse84Crypto::claim_after_board_init() }.unwrap();
        assert!(matches!(
            unsafe { Pse84Crypto::claim_after_board_init() },
            Err(Pse84CryptoError::Busy)
        ));
        assert_eq!(
            unsafe { Pse84Crypto::recover_after_board_reset() },
            Err(Pse84CryptoError::Busy)
        );
        assert_eq!(
            serialized(Diagnostic::Rng, || checked_word(false, || Ok(42))),
            Ok(42)
        );
        drop(token);
        let token = unsafe { Pse84Crypto::claim_after_board_init() }.unwrap();
        let mut words = (1..=15).chain([42]);
        assert_eq!(
            serialized(Diagnostic::Rng, || checked_word(true, || Ok(words
                .next()
                .unwrap()))),
            Err(Pse84CryptoError::EntropyHealth)
        );
        drop(token);
        let token = unsafe { Pse84Crypto::claim_after_board_init() }.unwrap();
        let mut buf = [1; 5];
        assert_eq!(
            rand_core::TryRng::try_fill_bytes(&mut token.rng(), &mut buf),
            Err(Pse84CryptoError::Poisoned)
        );
        assert_eq!(buf, [0; 5]);
        drop(token);
        unsafe { Pse84Crypto::recover_after_board_reset() }.unwrap();
        assert_eq!(
            serialized(Diagnostic::Rng, || checked_word(false, || Ok(42))),
            Ok(42)
        );
        unsafe { Pse84Crypto::recover_after_board_reset() }.unwrap();
    }

    #[test]
    fn warmup_and_monitor_failures_latch_before_release() {
        let _guard = STATE_TEST_LOCK.lock().unwrap();
        let mut words = [1, 2, 2].into_iter();
        assert_eq!(
            serialized(Diagnostic::Rng, || checked_word(true, || Ok(words
                .next()
                .unwrap()))),
            Err(Pse84CryptoError::EntropyHealth)
        );
        for error in [Pse84CryptoError::EntropyHealth, Pse84CryptoError::Timeout] {
            assert_eq!(
                serialized(Diagnostic::Hal, || Ok(())),
                Err(Pse84CryptoError::Poisoned)
            );
            unsafe { Pse84Crypto::recover_after_board_reset() }.unwrap();
            assert_eq!(
                serialized(Diagnostic::Rng, || checked_word(false, || Err(error))),
                Err(error)
            );
        }
        unsafe { Pse84Crypto::recover_after_board_reset() }.unwrap();
    }

    #[test]
    fn contention_does_not_poison_the_owner() {
        let _guard = STATE_TEST_LOCK.lock().unwrap();
        serialized(Diagnostic::Hal, || {
            assert_eq!(
                serialized(Diagnostic::Rng, || Ok(1)),
                Err(Pse84CryptoError::Busy)
            );
            assert_eq!(
                serialized(Diagnostic::Open, || Ok(())),
                Err(Pse84CryptoError::OpenFailed)
            );
            assert_eq!(last_error(), Some(Pse84CryptoError::OpenFailed));
            Ok(())
        })
        .unwrap();
        assert_eq!(last_error(), None);
        assert_eq!(serialized(Diagnostic::Rng, || Ok(2)), Ok(2));
    }

    #[test]
    fn open_does_not_disclose_failure_cause() {
        let _guard = STATE_TEST_LOCK.lock().unwrap();
        for cause in [
            Pse84CryptoError::OpenFailed,
            Pse84CryptoError::Hardware,
            Pse84CryptoError::Timeout,
        ] {
            assert_eq!(
                serialized::<()>(Diagnostic::Open, || Err(cause)),
                Err(Pse84CryptoError::OpenFailed)
            );
            assert_eq!(last_error(), Some(Pse84CryptoError::OpenFailed));
        }
    }
}
