//! AES-128 ECB on CRYP (F750/H735) or AES v2 (L562), plus AES-128-GCM via
//! CTR mode and software GHASH (SP 800-38D).

use ghash::{
    GHash,
    universal_hash::{KeyInit, UniversalHash},
};
use krabi_crypto_hal::ErrorKind;
use zeroize::Zeroizing;

use crate::chip::AesPeripheral;

const POLLS: usize = 1_000_000;

#[cfg(feature = "_aes-v2")]
type Regs = crate::chip::pac::aes::RegisterBlock;
#[cfg(feature = "_cryp")]
type Regs = crate::chip::pac::cryp::RegisterBlock;

#[cfg(feature = "_aes-v2")]
const CLEAR_FLAGS: u32 = (1 << 8) | (1 << 7); // ERRC | CCFC
#[cfg(feature = "_cryp")]
const FLUSH: u32 = 1 << 14; // FFLUSH

fn disable(regs: &Regs) {
    regs.cr().write(|w| unsafe { w.bits(0) });
    #[cfg(feature = "_aes-v2")]
    regs.cr().write(|w| unsafe { w.bits(CLEAR_FLAGS) });
    #[cfg(feature = "_cryp")]
    regs.cr().write(|w| unsafe { w.bits(FLUSH) });
}

#[cfg(feature = "_aes-v2")]
const BUSY: u32 = 1 << 3;
#[cfg(feature = "_cryp")]
const BUSY: u32 = 1 << 4;

/// Disable the peripheral and clear its key; `false` if it does not report
/// idle.
pub(super) fn stop(peripheral: &AesPeripheral) -> bool {
    let regs: &Regs = peripheral;
    disable(regs);
    let idle = (0..POLLS).any(|_| regs.sr().read().bits() & BUSY == 0);
    clear_keys(regs);
    idle
}

#[cfg(feature = "_cryp")]
fn write_cryp_key(regs: &Regs, w0: u32, w1: u32, w2: u32, w3: u32) {
    #[cfg(feature = "stm32f750")]
    {
        regs.key(2).klr().write(|w| unsafe { w.bits(w0) });
        regs.key(2).krr().write(|w| unsafe { w.bits(w1) });
        regs.key(3).klr().write(|w| unsafe { w.bits(w2) });
        regs.key(3).krr().write(|w| unsafe { w.bits(w3) });
    }
    #[cfg(feature = "stm32h735")]
    {
        regs.k2lr().write(|w| unsafe { w.bits(w0) });
        regs.k2rr().write(|w| unsafe { w.bits(w1) });
        regs.k3lr().write(|w| unsafe { w.bits(w2) });
        regs.k3rr().write(|w| unsafe { w.bits(w3) });
    }
}

fn clear_keys(regs: &Regs) {
    #[cfg(feature = "_aes-v2")]
    {
        regs.keyr3().write(|w| unsafe { w.bits(0) });
        regs.keyr2().write(|w| unsafe { w.bits(0) });
        regs.keyr1().write(|w| unsafe { w.bits(0) });
        regs.keyr0().write(|w| unsafe { w.bits(0) });
    }
    #[cfg(feature = "_cryp")]
    write_cryp_key(regs, 0, 0, 0, 0);
}

pub(super) struct Session<'a> {
    regs: &'a Regs,
}

impl<'a> Session<'a> {
    pub(super) fn start(peripheral: &'a AesPeripheral, key: &[u8; 16]) -> Self {
        let regs: &Regs = peripheral;
        disable(regs);

        let w0 = u32::from_be_bytes([key[0], key[1], key[2], key[3]]);
        let w1 = u32::from_be_bytes([key[4], key[5], key[6], key[7]]);
        let w2 = u32::from_be_bytes([key[8], key[9], key[10], key[11]]);
        let w3 = u32::from_be_bytes([key[12], key[13], key[14], key[15]]);

        #[cfg(feature = "_aes-v2")]
        {
            regs.keyr3().write(|w| unsafe { w.bits(w0) });
            regs.keyr2().write(|w| unsafe { w.bits(w1) });
            regs.keyr1().write(|w| unsafe { w.bits(w2) });
            regs.keyr0().write(|w| unsafe { w.bits(w3) });
            regs.cr().write(|w| unsafe { w.bits(1) }); // EN=1, ECB, 128-bit
        }
        #[cfg(feature = "_cryp")]
        {
            write_cryp_key(regs, w0, w1, w2, w3);
            regs.cr().write(|w| unsafe { w.bits((4 << 3) | FLUSH) }); // AES-ECB + flush FIFOs
            regs.cr().write(|w| unsafe { w.bits((4 << 3) | (1 << 15)) }); // CRYPEN=1
        }

        Self { regs }
    }

    pub(super) fn encrypt(&self, block: &mut [u8; 16]) -> Result<(), ErrorKind> {
        for &word in block.as_chunks::<4>().0 {
            let bits = u32::from_be_bytes(word);
            #[cfg(feature = "_aes-v2")]
            self.regs.dinr().write(|w| unsafe { w.bits(bits) });
            #[cfg(feature = "_cryp")]
            self.regs.din().write(|w| unsafe { w.bits(bits) });
        }

        for _ in 0..POLLS {
            let status = self.regs.sr().read().bits();
            #[cfg(feature = "_aes-v2")]
            {
                if status & 6 != 0 {
                    // RDERR | WRERR
                    break;
                }
                if status & 1 != 0 {
                    for word in block.as_chunks_mut::<4>().0 {
                        *word = self.regs.doutr().read().bits().to_be_bytes();
                    }
                    self.regs.cr().write(|w| unsafe { w.bits(1 | (1 << 7)) }); // EN | CCFC
                    return Ok(());
                }
            }
            #[cfg(feature = "_cryp")]
            {
                if status & 4 != 0 {
                    // OFNE
                    for word in block.as_chunks_mut::<4>().0 {
                        *word = self.regs.dout().read().bits().to_be_bytes();
                    }
                    return Ok(());
                }
            }
        }
        Err(ErrorKind::Backend)
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        disable(self.regs);
        clear_keys(self.regs);
    }
}

pub(super) fn encrypt_blocks(
    peripheral: &AesPeripheral,
    key: &[u8; 16],
    blocks: &mut [[u8; 16]],
) -> Result<(), ErrorKind> {
    let session = Session::start(peripheral, key);
    for block in blocks {
        session.encrypt(block)?;
    }
    Ok(())
}

pub(super) fn gcm(
    peripheral: &AesPeripheral,
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    opening: bool,
    tag: &mut [u8; 16],
) -> Result<(), ErrorKind> {
    let session = Session::start(peripheral, key);
    let mut h = Zeroizing::new([0u8; 16]);
    session.encrypt(&mut h)?;
    let mut mac = GHash::new((&*h).into());
    mac.update_padded(aad);
    if opening {
        mac.update_padded(buf);
    }

    let mut counter = [0u8; 16];
    counter[..12].copy_from_slice(nonce);
    counter[15] = 1;
    *tag = counter;
    session.encrypt(tag)?;

    // On 32-bit Cortex-M targets a slice cannot exhaust the 32-bit GCM counter.
    for (index, chunk) in buf.chunks_mut(16).enumerate() {
        counter[12..].copy_from_slice(&(2 + index as u32).to_be_bytes());
        let mut stream = Zeroizing::new(counter);
        session.encrypt(&mut stream)?;
        for (byte, k) in chunk.iter_mut().zip(stream.iter()) {
            *byte ^= k;
        }
    }

    if !opening {
        mac.update_padded(buf);
    }
    let mut lengths = [0u8; 16];
    lengths[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lengths[8..].copy_from_slice(&((buf.len() as u64) * 8).to_be_bytes());
    mac.update(&[lengths.into()]);
    for (byte, k) in tag.iter_mut().zip(mac.finalize()) {
        *byte ^= k;
    }
    Ok(())
}
