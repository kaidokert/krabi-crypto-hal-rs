//! HASH v4 register backend (STM32H533).

use krabi_crypto_hal::ErrorKind;

use super::SPIN_LIMIT;
use crate::chip::pac;

pub(super) fn init_sha256(hash: &pac::hash::RegisterBlock) {
    hash.cr().write(|w| {
        w.mode().clear_bit();
        unsafe {
            w.algo().bits(0b0011);
            w.datatype().bits(0b10);
        }
        w.init().set_bit()
    });
}

pub(super) fn init_hmac(hash: &pac::hash::RegisterBlock, long_key: bool) {
    hash.cr().write(|w| {
        w.mode().set_bit();
        w.lkey().bit(long_key);
        unsafe {
            w.algo().bits(0b0011);
            w.datatype().bits(0b10);
        }
        w.init().set_bit()
    });
}

pub(super) fn write_din(hash: &pac::hash::RegisterBlock, word: u32) {
    hash.din().write(|w| unsafe { w.bits(word) });
}

pub(super) fn write_hmac_word(
    hash: &pac::hash::RegisterBlock,
    word: [u8; 4],
) -> Result<(), ErrorKind> {
    if !wait_set(hash, |sr| sr.nbwp().bits() < 17) {
        return Err(ErrorKind::Backend);
    }
    write_din(hash, u32::from_le_bytes(word));
    Ok(())
}

pub(super) fn finish_phase(
    hash: &pac::hash::RegisterBlock,
    rem_bytes: usize,
) -> Result<(), ErrorKind> {
    wait_idle(hash)?;
    // NBLW must latch before DCAL.
    hash.str()
        .write(|w| unsafe { w.nblw().bits(8 * (rem_bytes as u8)) });
    hash.str().modify(|_, w| w.dcal().set_bit());
    wait_idle(hash)
}

pub(super) fn wait_idle(hash: &pac::hash::RegisterBlock) -> Result<(), ErrorKind> {
    if wait_set(hash, |sr| sr.busy().bit_is_clear()) {
        Ok(())
    } else {
        Err(ErrorKind::Backend)
    }
}

pub(super) fn wait_block(hash: &pac::hash::RegisterBlock) -> Result<(), ErrorKind> {
    wait_idle(hash)?;
    if wait_set(hash, |sr| sr.dinis().bit_is_set()) {
        Ok(())
    } else {
        Err(ErrorKind::Backend)
    }
}

pub(super) fn wait_digest(hash: &pac::hash::RegisterBlock) -> Result<(), ErrorKind> {
    if wait_set(hash, |sr| sr.dcis().bit_is_set()) {
        Ok(())
    } else {
        Err(ErrorKind::Backend)
    }
}

fn wait_set(hash: &pac::hash::RegisterBlock, pred: impl Fn(&pac::hash::sr::R) -> bool) -> bool {
    for _ in 0..SPIN_LIMIT {
        if pred(&hash.sr().read()) {
            return true;
        }
    }
    false
}

pub(super) fn read_digest(hash: &pac::hash::RegisterBlock) -> [u8; 32] {
    let words = [
        hash.hr0().read().bits(),
        hash.hr1().read().bits(),
        hash.hr2().read().bits(),
        hash.hr3().read().bits(),
        hash.hr4().read().bits(),
        hash.hr5().read().bits(),
        hash.hr6().read().bits(),
        hash.hr7().read().bits(),
    ];
    let mut out = [0u8; 32];
    for (i, word) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}
