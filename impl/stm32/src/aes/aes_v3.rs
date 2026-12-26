//! Native STM32H533 AES-128-GCM register driver (RM0481).
//!
//! Hardware note (verified on H533): the AES peripheral clears `CR.EN` at the
//! end of the init phase, so `EN` is re-asserted on every phase transition.

use krabi_crypto_hal::ErrorKind;
use zeroize::Zeroizing;

use crate::chip::pac::aes::RegisterBlock;

const SPIN_LIMIT: u32 = 20_000_000;

fn clear_flags(aes: &RegisterBlock) {
    aes.icr()
        .write(|w| w.ccf().set_bit().rweif().set_bit().keif().set_bit());
}

fn disable_and_wait(aes: &RegisterBlock) -> Result<(), ErrorKind> {
    aes.cr().modify(|_, w| w.en().clear_bit());
    for _ in 0..SPIN_LIMIT {
        if aes.cr().read().en().bit_is_clear() && aes.sr().read().busy().bit_is_clear() {
            return Ok(());
        }
    }
    Err(ErrorKind::Backend)
}

/// Disable the peripheral and clear its key; `false` if it does not report
/// idle.
pub(super) fn stop(aes: &RegisterBlock) -> bool {
    let idle = disable_and_wait(aes).is_ok();
    clear_key(aes);
    idle
}

fn clear_key(aes: &RegisterBlock) {
    aes.keyr3().reset();
    aes.keyr2().reset();
    aes.keyr1().reset();
    aes.keyr0().reset();
}

fn wait_ccf(aes: &RegisterBlock) -> Result<(), ErrorKind> {
    for _ in 0..SPIN_LIMIT {
        let status = aes.isr().read();
        if status.rweif().bit_is_set() || status.keif().bit_is_set() {
            return Err(ErrorKind::Backend);
        }
        if status.ccf().bit_is_set() {
            aes.icr().write(|w| w.ccf().set_bit());
            return Ok(());
        }
    }
    Err(ErrorKind::Backend)
}

fn din_block(aes: &RegisterBlock, b: &[u8; 16]) {
    let mut i = 0;
    while i < 16 {
        aes.dinr().write(|w| unsafe {
            w.din()
                .bits(u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]))
        });
        i += 4;
    }
}

fn dout_block(aes: &RegisterBlock, o: &mut [u8; 16]) {
    let mut i = 0;
    while i < 16 {
        let word = aes.doutr().read().dout().bits();
        o[i..i + 4].copy_from_slice(&word.to_be_bytes());
        i += 4;
    }
}

pub(super) fn gcm(
    aes: &RegisterBlock,
    key: &[u8; 16],
    iv: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    encrypt: bool,
    tag: &mut [u8; 16],
) -> Result<(), ErrorKind> {
    disable_and_wait(aes)?;
    clear_flags(aes);
    let result = run_gcm(aes, key, iv, aad, buf, encrypt, tag);
    let stopped = disable_and_wait(aes);
    clear_flags(aes);
    clear_key(aes);
    result.and(stopped)
}

fn run_gcm(
    aes: &RegisterBlock,
    key: &[u8; 16],
    iv: &[u8; 12],
    aad: &[u8],
    buf: &mut [u8],
    encrypt: bool,
    tag: &mut [u8; 16],
) -> Result<(), ErrorKind> {
    // Init phase (EN=0 while configuring).
    aes.cr().write(|w| {
        unsafe {
            w.chmod().bits(0b11);
            w.datatype().bits(0b00);
            w.mode().bits(if encrypt { 0b00 } else { 0b10 });
            w.gcmph().bits(0b00);
            w.npblb().bits(0);
        }
        w.chmod_1().clear_bit(); // CHMOD = 0b011 (GCM)
        w.keysize().clear_bit(); // 128-bit
        w.en().clear_bit()
    });
    aes.keyr3().write(|w| unsafe {
        w.key()
            .bits(u32::from_be_bytes([key[0], key[1], key[2], key[3]]))
    });
    aes.keyr2().write(|w| unsafe {
        w.key()
            .bits(u32::from_be_bytes([key[4], key[5], key[6], key[7]]))
    });
    aes.keyr1().write(|w| unsafe {
        w.key()
            .bits(u32::from_be_bytes([key[8], key[9], key[10], key[11]]))
    });
    aes.keyr0().write(|w| unsafe {
        w.key()
            .bits(u32::from_be_bytes([key[12], key[13], key[14], key[15]]))
    });
    aes.ivr3().write(|w| unsafe {
        w.ivi()
            .bits(u32::from_be_bytes([iv[0], iv[1], iv[2], iv[3]]))
    });
    aes.ivr2().write(|w| unsafe {
        w.ivi()
            .bits(u32::from_be_bytes([iv[4], iv[5], iv[6], iv[7]]))
    });
    aes.ivr1().write(|w| unsafe {
        w.ivi()
            .bits(u32::from_be_bytes([iv[8], iv[9], iv[10], iv[11]]))
    });
    aes.ivr0().write(|w| unsafe { w.ivi().bits(0x0000_0002) });
    aes.cr().modify(|_, w| w.en().set_bit());
    wait_ccf(aes)?;

    // Header phase (AAD).
    if !aad.is_empty() {
        aes.cr()
            .modify(|_, w| unsafe { w.gcmph().bits(0b01) }.en().set_bit());
        let full = aad.len() / 16;
        for i in 0..full {
            let mut b = [0u8; 16];
            b.copy_from_slice(&aad[i * 16..i * 16 + 16]);
            din_block(aes, &b);
            wait_ccf(aes)?;
        }
        let rem = aad.len() % 16;
        if rem != 0 {
            let mut b = [0u8; 16];
            b[..rem].copy_from_slice(&aad[full * 16..]);
            din_block(aes, &b);
            wait_ccf(aes)?;
        }
    }

    // Payload phase (in place).
    let data_len = buf.len();
    if data_len != 0 {
        aes.cr()
            .modify(|_, w| unsafe { w.gcmph().bits(0b10) }.en().set_bit());
        let full = data_len / 16;
        for i in 0..full {
            let mut b = Zeroizing::new([0u8; 16]);
            b.copy_from_slice(&buf[i * 16..i * 16 + 16]);
            din_block(aes, &b);
            wait_ccf(aes)?;
            let mut o = Zeroizing::new([0u8; 16]);
            dout_block(aes, &mut o);
            buf[i * 16..i * 16 + 16].copy_from_slice(&o[..]);
        }
        let rem = data_len % 16;
        if rem != 0 {
            aes.cr()
                .modify(|_, w| unsafe { w.npblb().bits((16 - rem) as u8) });
            let mut b = Zeroizing::new([0u8; 16]);
            b[..rem].copy_from_slice(&buf[full * 16..]);
            din_block(aes, &b);
            wait_ccf(aes)?;
            let mut o = Zeroizing::new([0u8; 16]);
            dout_block(aes, &mut o);
            buf[full * 16..].copy_from_slice(&o[..rem]);
            aes.cr().modify(|_, w| unsafe { w.npblb().bits(0) });
        }
    }

    // Final phase (length block -> tag).
    aes.cr()
        .modify(|_, w| unsafe { w.gcmph().bits(0b11) }.en().set_bit());
    let aad_bits = (aad.len() as u64) * 8;
    let data_bits = (data_len as u64) * 8;
    aes.dinr()
        .write(|w| unsafe { w.din().bits((aad_bits >> 32) as u32) });
    aes.dinr()
        .write(|w| unsafe { w.din().bits(aad_bits as u32) });
    aes.dinr()
        .write(|w| unsafe { w.din().bits((data_bits >> 32) as u32) });
    aes.dinr()
        .write(|w| unsafe { w.din().bits(data_bits as u32) });
    wait_ccf(aes)?;
    dout_block(aes, tag);
    let status = aes.isr().read();
    if status.rweif().bit_is_set() || status.keif().bit_is_set() {
        return Err(ErrorKind::Backend);
    }
    Ok(())
}
