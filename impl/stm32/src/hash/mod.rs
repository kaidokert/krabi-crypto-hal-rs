//! Incremental SHA-256 and HKDF-SHA256 on the STM32 HASH peripheral.
//!
//! No [`Sha256State`] owns the peripheral between calls: complete 64-byte
//! blocks are compressed on HASH and the 54-word context-swap state is saved
//! into the caller-owned state, while partial blocks stay in `tail`.

#[cfg(feature = "_hash-v2")]
mod v2;
#[cfg(feature = "_hash-v4")]
mod v4;

#[cfg(feature = "_hash-v2")]
use v2 as hw;
#[cfg(feature = "_hash-v4")]
use v4 as hw;

use krabi_crypto_hal::alg::Sha256;
use krabi_crypto_hal::{ErrorKind, ErrorType, Hash, HashParams, HashSnapshot, Hkdf, State};
use zeroize::{Zeroize, Zeroizing};

use crate::chip::pac;

pub(crate) const SPIN_LIMIT: usize = 1_000_000;
const SHA256_BLOCK_BYTES: usize = 64;
// HASH compresses the first block after accepting one lookahead word.
const SHA256_FIRST_SUSPEND_BYTES: usize = SHA256_BLOCK_BYTES + 4;
const SHA256_CONTEXT_WORDS: usize = 54;
const CSR0_OFFSET: usize = 0xf8;

/// Owns the STM32 HASH peripheral.
///
/// The board enables the HASH clock before calling [`Stm32Hash::new`].
pub struct Stm32Hash {
    peripheral: pac::HASH,
}

impl Stm32Hash {
    /// Take ownership of the clocked HASH peripheral.
    pub fn new(peripheral: pac::HASH) -> Self {
        Self { peripheral }
    }

    /// Release the underlying PAC peripheral token.
    pub fn free(self) -> pac::HASH {
        self.peripheral
    }

    #[cfg(any(feature = "_pka-v1", feature = "_pka-v2"))]
    pub(crate) fn hmac_sha256(
        &mut self,
        key: &[u8; 32],
        parts: &[&[u8]],
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        hmac(&self.peripheral, key, parts, out)
    }
}

/// Incremental SHA-256 context stored in the STM32 HASH context-swap format.
///
/// `Clone` is a plain memory copy and cloned contexts can be resumed in any
/// order. All fields are zeroized on drop.
#[derive(Clone)]
pub struct Sha256State {
    context: [u32; SHA256_CONTEXT_WORDS],
    tail: [u8; SHA256_FIRST_SUSPEND_BYTES],
    tail_len: u8,
    initialized: bool,
    failed: bool,
}

impl Default for Sha256State {
    fn default() -> Self {
        Self {
            context: [0; SHA256_CONTEXT_WORDS],
            tail: [0; SHA256_FIRST_SUSPEND_BYTES],
            tail_len: 0,
            initialized: false,
            failed: false,
        }
    }
}

impl Zeroize for Sha256State {
    fn zeroize(&mut self) {
        self.context.zeroize();
        self.tail.zeroize();
        self.tail_len.zeroize();
        self.initialized.zeroize();
        self.failed.zeroize();
    }
}

impl Drop for Sha256State {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ErrorType for Stm32Hash {
    type Error = ErrorKind;
}

impl HashParams<Sha256> for Stm32Hash {
    type State = Sha256State;
}

impl Hash<Sha256> for Stm32Hash {
    fn init(&mut self) -> Result<State<Sha256, Sha256State>, ErrorKind> {
        Ok(State::new(Sha256State::default()))
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Sha256State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        let state = state.as_inner_mut();
        if state.failed {
            return Err(ErrorKind::Poisoned);
        }
        if let Err(error) = state.update_hardware(&self.peripheral, data) {
            state.failed = true;
            return Err(error);
        }
        Ok(())
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Sha256State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        self.snapshot(&state, out)
    }
}

impl HashSnapshot<Sha256> for Stm32Hash {
    fn snapshot(
        &mut self,
        state: &State<Sha256, Sha256State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        let state = state.as_inner();
        if state.failed {
            return Err(ErrorKind::Poisoned);
        }
        *out = state.finalize_hardware(&self.peripheral)?;
        Ok(())
    }
}

impl Hkdf<Sha256> for Stm32Hash {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        let zero_salt = [0; 32];
        let salt = if salt.is_empty() { &zero_salt } else { salt };
        prk.zeroize();
        hmac(&self.peripheral, salt, &[ikm], prk)
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        if out.len() > 255 * 32 {
            return Err(ErrorKind::Length);
        }
        let mut previous = Zeroizing::new([0; 32]);
        let mut previous_len = 0;
        for (index, chunk) in out.chunks_mut(32).enumerate() {
            let counter = [(index + 1) as u8];
            let mut next = Zeroizing::new([0; 32]);
            if let Err(error) = hmac(
                &self.peripheral,
                prk,
                &[&previous[..previous_len], info, &counter],
                &mut next,
            ) {
                out.zeroize();
                return Err(error);
            }
            chunk.copy_from_slice(&next[..chunk.len()]);
            core::mem::swap(&mut previous, &mut next);
            previous_len = 32;
        }
        Ok(())
    }
}

/// Resets HASH to idle SHA-256 mode on every exit, including HMAC errors.
struct HashReset<'a>(&'a pac::hash::RegisterBlock);

impl Drop for HashReset<'_> {
    fn drop(&mut self) {
        let _ = hw::wait_idle(self.0);
        hw::init_sha256(self.0);
    }
}

fn hmac(
    hash: &pac::hash::RegisterBlock,
    key: &[u8],
    parts: &[&[u8]],
    out: &mut [u8; 32],
) -> Result<(), ErrorKind> {
    out.zeroize();
    if parts.iter().all(|part| part.is_empty()) {
        // The STM32 HASH peripheral's hardware HMAC state machine stalls
        // (DCIS never sets) when the message phase has zero bytes. Fall back
        // to plain hardware SHA-256 for empty messages:
        // HMAC(K, "") = SHA-256((K ^ opad) || SHA-256(K ^ ipad)).
        return hmac_empty(hash, key, out);
    }
    hw::wait_idle(hash)?;
    let _reset = HashReset(hash);
    hw::init_hmac(hash, key.len() > 64);

    let result = (|| {
        hmac_phase(hash, &[key])?;
        hmac_phase(hash, parts)?;
        hmac_phase(hash, &[key])?;
        hw::wait_digest(hash)?;
        *out = hw::read_digest(hash);
        Ok(())
    })();

    if result.is_err() {
        out.zeroize();
    }
    result
}

fn sha256_one_shot(
    hash: &pac::hash::RegisterBlock,
    parts: &[&[u8]],
    out: &mut [u8; 32],
) -> Result<(), ErrorKind> {
    let mut state = Sha256State::default();
    for part in parts {
        state.update_hardware(hash, part)?;
    }
    *out = state.finalize_hardware(hash)?;
    Ok(())
}

fn hmac_empty(
    hash: &pac::hash::RegisterBlock,
    key: &[u8],
    out: &mut [u8; 32],
) -> Result<(), ErrorKind> {
    let mut key_block = Zeroizing::new([0u8; SHA256_BLOCK_BYTES]);
    if key.len() > SHA256_BLOCK_BYTES {
        let mut hashed = Zeroizing::new([0u8; 32]);
        sha256_one_shot(hash, &[key], &mut hashed)?;
        key_block[..32].copy_from_slice(&hashed[..]);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut pad = Zeroizing::new([0u8; SHA256_BLOCK_BYTES]);
    for (p, &k) in pad.iter_mut().zip(key_block.iter()) {
        *p = k ^ 0x36;
    }
    let mut inner = Zeroizing::new([0u8; 32]);
    sha256_one_shot(hash, &[&pad[..]], &mut inner)?;

    for (p, &k) in pad.iter_mut().zip(key_block.iter()) {
        *p = k ^ 0x5c;
    }
    if let Err(error) = sha256_one_shot(hash, &[&pad[..], &inner[..]], out) {
        out.zeroize();
        return Err(error);
    }
    Ok(())
}

fn hmac_phase(hash: &pac::hash::RegisterBlock, parts: &[&[u8]]) -> Result<(), ErrorKind> {
    let mut word = Zeroizing::new([0u8; 4]);
    let mut used = 0;
    for &part in parts {
        let mut part = part;
        if used != 0 {
            let take = part.len().min(word.len() - used);
            word[used..used + take].copy_from_slice(&part[..take]);
            used += take;
            part = &part[take..];
            if used < word.len() {
                continue;
            }
            hw::write_hmac_word(hash, *word)?;
            word.zeroize();
        }
        let (chunks, tail) = part.as_chunks::<4>();
        for &chunk in chunks {
            hw::write_hmac_word(hash, chunk)?;
        }
        used = tail.len();
        word[..used].copy_from_slice(tail);
    }
    if used != 0 {
        hw::write_hmac_word(hash, *word)?;
    }
    hw::finish_phase(hash, used)
}

impl Sha256State {
    fn tail_bytes(&self) -> Result<&[u8], ErrorKind> {
        let len = usize::from(self.tail_len);
        if len >= self.threshold() {
            return Err(ErrorKind::Backend);
        }
        self.tail.get(..len).ok_or(ErrorKind::Backend)
    }

    fn threshold(&self) -> usize {
        if self.initialized {
            SHA256_BLOCK_BYTES
        } else {
            SHA256_FIRST_SUSPEND_BYTES
        }
    }

    fn append(&mut self, bytes: &[u8]) -> Result<(), ErrorKind> {
        let start = usize::from(self.tail_len);
        let space = self.tail.get_mut(start..).ok_or(ErrorKind::Backend)?;
        let (dest, _) = space
            .split_at_mut_checked(bytes.len())
            .ok_or(ErrorKind::Backend)?;
        for (slot, byte) in dest.iter_mut().zip(bytes) {
            *slot = *byte;
        }
        self.tail_len = u8::try_from(start + bytes.len()).map_err(|_| ErrorKind::Backend)?;
        Ok(())
    }

    fn update_hardware(
        &mut self,
        hash: &pac::hash::RegisterBlock,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        let len = self.tail_bytes()?.len();
        let threshold = self.threshold();
        let Some((prefix, rest)) = data.split_at_checked(threshold - len) else {
            return self.append(data);
        };
        let _reset = HashReset(hash);
        self.resume(hash)?;
        let first = if len == 0 {
            prefix
        } else {
            self.append(prefix)?;
            self.tail.get(..threshold).ok_or(ErrorKind::Backend)?
        };
        write_words(hash, first);
        hw::wait_block(hash)?;
        let (blocks, remainder) = rest.as_chunks::<SHA256_BLOCK_BYTES>();
        for block in blocks {
            write_words(hash, block);
            hw::wait_block(hash)?;
        }
        save_context(hash, &mut self.context);
        self.initialized = true;
        self.tail.zeroize();
        self.tail_len = 0;
        self.append(remainder)
    }

    fn resume(&self, hash: &pac::hash::RegisterBlock) -> Result<(), ErrorKind> {
        hw::wait_idle(hash)?;
        hw::init_sha256(hash);
        if self.initialized {
            restore_context(hash, &self.context);
        }
        Ok(())
    }

    fn finalize_hardware(&self, hash: &pac::hash::RegisterBlock) -> Result<[u8; 32], ErrorKind> {
        let tail = self.tail_bytes()?;
        let _reset = HashReset(hash);
        self.resume(hash)?;
        write_words(hash, tail);
        hw::finish_phase(hash, tail.len() % 4)?;
        hw::wait_digest(hash)?;
        Ok(hw::read_digest(hash))
    }
}

fn write_words(hash: &pac::hash::RegisterBlock, data: &[u8]) {
    let mut i = 0;
    while i < data.len() {
        let byte = |offset: usize| data.get(i + offset).copied().unwrap_or(0);
        let word = Zeroizing::new([byte(0), byte(1), byte(2), byte(3)]);
        hw::write_din(hash, u32::from_le_bytes(*word));
        i += 4;
    }
}

fn csr_ptr(hash: &pac::hash::RegisterBlock) -> *mut u32 {
    core::ptr::from_ref(hash)
        .cast::<u8>()
        .wrapping_add(CSR0_OFFSET)
        .cast_mut()
        .cast()
}

fn save_context(hash: &pac::hash::RegisterBlock, out: &mut [u32; SHA256_CONTEXT_WORDS]) {
    let csr = csr_ptr(hash);
    for (index, word) in out.iter_mut().enumerate() {
        // SAFETY: CSR0..CSR53 are 54 contiguous 32-bit registers at HASH + 0xf8.
        *word = unsafe { core::ptr::read_volatile(csr.add(index)) };
    }
}

fn restore_context(hash: &pac::hash::RegisterBlock, context: &[u32; SHA256_CONTEXT_WORDS]) {
    let csr = csr_ptr(hash);
    for (index, word) in context.iter().enumerate() {
        // SAFETY: CSR0..CSR53 are 54 contiguous 32-bit registers at HASH + 0xf8.
        unsafe { core::ptr::write_volatile(csr.add(index), *word) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_tail_stops_before_the_next_suspend_boundary() {
        for (initialized, threshold) in [(false, 68), (true, 64)] {
            let mut state = Sha256State {
                initialized,
                ..Sha256State::default()
            };
            let bytes: [u8; 68] = core::array::from_fn(|i| i as u8);
            for len in 0..threshold {
                assert_eq!(state.tail_bytes().unwrap(), &bytes[..len]);
                state.append(&bytes[len..=len]).unwrap();
            }
            // A complete block must be submitted before another update or finalization.
            assert_eq!(state.tail_bytes(), Err(ErrorKind::Backend));
        }
    }

    #[test]
    fn oversized_append_leaves_the_tail_intact() {
        let mut state = Sha256State::default();
        state.append(b"abc").unwrap();
        assert_eq!(state.append(&[0; 66]), Err(ErrorKind::Backend));
        assert_eq!(state.tail_bytes().unwrap(), b"abc");
    }
}
