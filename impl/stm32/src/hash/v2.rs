//! HASH v2 register backend (STM32F750, STM32H735, STM32L562).

use krabi_crypto_hal::ErrorKind;

use super::SPIN_LIMIT;
use crate::chip::pac;

// ALGO1=1 (bit 18), ALGO0=1 (bit 7) => SHA-256; DATATYPE=0b10 (bytes); INIT=1.
const SHA256_INIT: u32 = (1 << 18) | (1 << 7) | (2 << 4) | (1 << 2);
const MODE_HMAC: u32 = 1 << 6;
const LKEY: u32 = 1 << 16;
const DCAL: u32 = 1 << 8;
const BUSY: u32 = 1 << 3;
const DINIS: u32 = 1 << 0;
const DCIS: u32 = 1 << 1;
const DIGEST_OFFSET: usize = 0x310;

pub(super) fn init_sha256(hash: &pac::hash::RegisterBlock) {
    hash.cr().write(|w| unsafe { w.bits(SHA256_INIT) });
}

pub(super) fn init_hmac(hash: &pac::hash::RegisterBlock, long_key: bool) {
    let bits = SHA256_INIT | MODE_HMAC | if long_key { LKEY } else { 0 };
    hash.cr().write(|w| unsafe { w.bits(bits) });
}

pub(super) fn write_din(hash: &pac::hash::RegisterBlock, word: u32) {
    hash.din().write(|w| unsafe { w.bits(word) });
}

pub(super) fn write_hmac_word(
    hash: &pac::hash::RegisterBlock,
    word: [u8; 4],
) -> Result<(), ErrorKind> {
    write_din(hash, u32::from_le_bytes(word));
    wait_idle(hash)
}

pub(super) fn finish_phase(
    hash: &pac::hash::RegisterBlock,
    rem_bytes: usize,
) -> Result<(), ErrorKind> {
    wait_idle(hash)?;
    let bits = (rem_bytes as u32) * 8;
    // NBLW must latch before DCAL.
    hash.str().write(|w| unsafe { w.bits(bits) });
    hash.str().write(|w| unsafe { w.bits(bits | DCAL) });
    wait_idle(hash)
}

pub(super) fn wait_idle(hash: &pac::hash::RegisterBlock) -> Result<(), ErrorKind> {
    wait_mask(hash, BUSY, 0)
}

pub(super) fn wait_block(hash: &pac::hash::RegisterBlock) -> Result<(), ErrorKind> {
    wait_mask(hash, BUSY | DINIS, DINIS)
}

pub(super) fn wait_digest(hash: &pac::hash::RegisterBlock) -> Result<(), ErrorKind> {
    wait_mask(hash, DCIS, DCIS)
}

fn wait_mask(hash: &pac::hash::RegisterBlock, mask: u32, expected: u32) -> Result<(), ErrorKind> {
    for _ in 0..SPIN_LIMIT {
        if hash.sr().read().bits() & mask == expected {
            return Ok(());
        }
    }
    Err(ErrorKind::Backend)
}

pub(super) fn read_digest(hash: &pac::hash::RegisterBlock) -> [u8; 32] {
    let base = core::ptr::from_ref(hash)
        .cast::<u8>()
        .wrapping_add(DIGEST_OFFSET)
        .cast::<u32>();
    let mut out = [0u8; 32];
    for (i, chunk) in out.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        // SAFETY: HR0..HR7 are 8 contiguous 32-bit digest registers at HASH + 0x310.
        let word = unsafe { core::ptr::read_volatile(base.add(i)) };
        *chunk = word.to_be_bytes();
    }
    out
}
