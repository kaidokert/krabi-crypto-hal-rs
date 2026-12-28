//! STM32H533 PKA v2 backend (RM0481).
//!
//! Operand RAM starts at `PKA_base + 0x400`, derived from the PAC register
//! block pointer so Secure and Non-secure aliases match automatically. Word
//! indices are `(RM0481 byte_offset - 0x400) / 4`.

use krabi_crypto_hal::ErrorKind;
use zeroize::Zeroizing;

use super::SignOutcome;
use crate::chip::pac::pka::RegisterBlock;
use crate::p256::{P256_A_ABS, P256_A_POS, P256_B, P256_GX, P256_GY, P256_N, P256_P};
use crate::x25519::{Field25519, P25519};

pub(super) const MAX_MODEXP_BYTES: usize = 256; // 2048-bit

const SPIN: u32 = 20_000_000;
/// PKA RAM size in words (RM0481; `PKA_RAM_SIZE` in ST's H5 HAL).
const RAM_WORDS: usize = 1334;
const ECDSA_VALID_MAGIC: u32 = 0xD60D;
const SIGN_R_ZERO: u32 = 0xA3B7;
const SIGN_S_ZERO: u32 = 0xF946;

// Modular exponentiation (mode 0x00)
const MODEXP_EXP_NB_BITS: usize = 0;
const MODEXP_OP_NB_BITS: usize = 2;
const MODEXP_BASE: usize = 538;
const MODEXP_EXPONENT: usize = 670;
const MODEXP_MODULUS: usize = 802;
const MODEXP_RESULT: usize = 270;
const MODEXP_ERROR: usize = 934;
const MODE_MODULAR_EXP: u8 = 0x00;

// Modular field arithmetic
const ARITH_NB_BITS: usize = 2;
const ARITH_OP1: usize = 404;
const ARITH_OP2: usize = 538;
const ARITH_MODULUS: usize = 802;
const ARITH_RESULT: usize = 670;
const MODRED_OP_NB_BITS: usize = 0;
const MODRED_MOD_NB_BITS: usize = 2;
const MODE_ARITH_MUL: u8 = 0x0b;
const MODE_MOD_REDUCE: u8 = 0x0d;
const MODE_MOD_ADD: u8 = 0x0e;
const MODE_MOD_SUB: u8 = 0x0f;

// ECDSA verify (mode 0x26)
const W_ORDER_NB_BITS: usize = 2;
const W_MOD_NB_BITS: usize = 50;
const W_A_SIGN: usize = 26;
const W_A_COEFF: usize = 28;
const W_MOD_P: usize = 52;
const W_GX: usize = 158;
const W_GY: usize = 180;
const W_QX: usize = 958;
const W_QY: usize = 980;
const W_SIG_R: usize = 824;
const W_SIG_S: usize = 538;
const W_HASH: usize = 1002;
const W_ORDER_N: usize = 802;
const W_RESULT: usize = 116;
const MODE_ECDSA_VERIFY: u8 = 0x26;

// ECC scalar multiplication (mode 0x20)
const ECCMUL_EXP_NB_BITS: usize = 0;
const ECCMUL_OP_NB_BITS: usize = 2;
const ECCMUL_A_SIGN: usize = 4;
const ECCMUL_A_COEFF: usize = 6;
const ECCMUL_B_COEFF: usize = 72;
const ECCMUL_MOD_P: usize = 802;
const ECCMUL_K: usize = 936;
const ECCMUL_PX: usize = 94;
const ECCMUL_PY: usize = 28;
const ECCMUL_N: usize = 738;
const ECCMUL_OUT_X: usize = 94;
const ECCMUL_OUT_Y: usize = 116;
const ECCMUL_OUT_ERROR: usize = 160;
const MODE_ECC_MUL: u8 = 0x20;

// ECDSA sign (mode 0x24)
const SIGN_ORDER_NB_BITS: usize = 0;
const SIGN_MOD_NB_BITS: usize = 2;
const SIGN_A_SIGN: usize = 4;
const SIGN_A_COEFF: usize = 6;
const SIGN_B_COEFF: usize = 72;
const SIGN_MOD_P: usize = 802;
const SIGN_K: usize = 936;
const SIGN_GX: usize = 94;
const SIGN_GY: usize = 28;
const SIGN_HASH_Z: usize = 762;
const SIGN_PRIV_D: usize = 714;
const SIGN_ORDER_N: usize = 738;
const SIGN_OUT_R: usize = 204;
const SIGN_OUT_S: usize = 226;
const SIGN_OUT_ERROR: usize = 760;
const MODE_ECDSA_SIGN: u8 = 0x24;

#[inline(always)]
fn pka_ram_ptr(pka: &RegisterBlock) -> *mut u32 {
    (core::ptr::from_ref(pka) as usize + 0x400) as *mut u32
}

#[inline(always)]
unsafe fn ram_w(pka: &RegisterBlock, word: usize, value: u32) {
    unsafe { core::ptr::write_volatile(pka_ram_ptr(pka).add(word), value) }
}

#[inline(always)]
unsafe fn ram_r(pka: &RegisterBlock, word: usize) -> u32 {
    unsafe { core::ptr::read_volatile(pka_ram_ptr(pka).add(word)) }
}

fn clear_flags(pka: &RegisterBlock) {
    pka.clrfr().write(|w| {
        w.procendfc().set_bit();
        w.ramerrfc().set_bit();
        w.addrerrfc().set_bit();
        w.operrfc().set_bit()
    });
}

fn pka_enable(pka: &RegisterBlock, poisoned: &mut bool) -> Result<(), ErrorKind> {
    if *poisoned {
        return Err(ErrorKind::Poisoned);
    }
    let mut spun = 0u32;
    while pka.cr().read().en().bit_is_clear() && spun < SPIN {
        pka.cr().write(|w| w.en().set_bit());
        spun += 1;
    }
    spun = 0;
    while pka.sr().read().initok().bit_is_clear() && spun < SPIN {
        spun += 1;
    }
    clear_flags(pka);
    if pka.sr().read().initok().bit_is_set() {
        Ok(())
    } else {
        *poisoned = true;
        Err(ErrorKind::Backend)
    }
}

fn pka_run(pka: &RegisterBlock, poisoned: &mut bool, mode: u8) -> Result<(), ErrorKind> {
    pka.cr().modify(|_, w| unsafe { w.mode().bits(mode) });
    pka.cr().modify(|_, w| w.start().set_bit());
    let mut spun = 0u32;
    while pka.sr().read().procendf().bit_is_clear() && spun < SPIN {
        spun += 1;
    }
    let sr = pka.sr().read();
    if sr.procendf().bit_is_clear() {
        pka.cr().write(|w| w.en().clear_bit());
        clear_flags(pka);
        *poisoned = true;
        return Err(ErrorKind::Backend);
    }
    let ok =
        sr.ramerrf().bit_is_clear() && sr.addrerrf().bit_is_clear() && sr.operrf().bit_is_clear();
    clear_flags(pka);
    if ok {
        Ok(())
    } else {
        *poisoned = true;
        Err(ErrorKind::Backend)
    }
}

/// Abort any running command and zero all of PKA RAM.
///
/// Clearing `EN` aborts a command in progress. Returns `false` if the PKA does
/// not come back idle; RAM may then hold operands until an RCC reset.
pub(super) fn wipe(pka: &RegisterBlock) -> bool {
    pka.cr().write(|w| w.en().clear_bit());
    let mut spun = 0u32;
    while pka.cr().read().en().bit_is_clear() && spun < SPIN {
        pka.cr().write(|w| w.en().set_bit());
        spun += 1;
    }
    spun = 0;
    while (pka.sr().read().initok().bit_is_clear() || pka.sr().read().busy().bit_is_set())
        && spun < SPIN
    {
        spun += 1;
    }
    let sr = pka.sr().read();
    let idle =
        pka.cr().read().en().bit_is_set() && sr.initok().bit_is_set() && sr.busy().bit_is_clear();
    if idle {
        clear_ram(pka);
    }
    clear_flags(pka);
    pka.cr().write(|w| w.en().clear_bit());
    idle
}

fn bit_len_be(x: &[u8]) -> u32 {
    for (i, &b) in x.iter().enumerate() {
        if b != 0 {
            return ((x.len() - 1 - i) as u32) * 8 + (8 - b.leading_zeros());
        }
    }
    0
}

unsafe fn write_operand_be(pka: &RegisterBlock, base_word: usize, be: &[u8], word_count: usize) {
    let mut bytes = be.iter().rev().copied();
    unsafe {
        for word_index in 0..word_count {
            let word = u32::from_le_bytes(core::array::from_fn(|_| bytes.next().unwrap_or(0)));
            ram_w(pka, base_word + word_index, word);
        }
        ram_w(pka, base_word + word_count, 0);
        ram_w(pka, base_word + word_count + 1, 0);
    }
}

unsafe fn read_operand_be(pka: &RegisterBlock, base_word: usize, out: &mut [u8]) {
    unpack_operand(out, |index| unsafe { ram_r(pka, base_word + index) });
}

// PKA returns the least significant word first. A short leading chunk
// takes only the low bytes of the most significant word.
fn unpack_operand(out: &mut [u8], mut read: impl FnMut(usize) -> u32) {
    for (index, chunk) in out.rchunks_mut(4).enumerate() {
        let word = read(index);
        for (byte, value) in chunk.iter_mut().rev().zip(word.to_le_bytes()) {
            *byte = value;
        }
    }
}

/// Zero all of PKA RAM, including the sequencer's working area, which can
/// hold values derived from secret operands. Call only while the PKA is
/// enabled and idle.
fn clear_ram(pka: &RegisterBlock) {
    for word in 0..RAM_WORDS {
        unsafe { ram_w(pka, word, 0) };
    }
}

fn modular_binary_enabled(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    lhs: &[u8],
    rhs: &[u8],
    modulus: &[u8],
    out: &mut [u8],
    mode: u8,
) -> Result<(), ErrorKind> {
    let bytes = modulus.len();
    let out = out.get_mut(..bytes).ok_or(ErrorKind::Length)?;
    let words = bytes.div_ceil(4);
    unsafe {
        ram_w(pka, ARITH_NB_BITS, (bytes * 8) as u32);
        write_operand_be(pka, ARITH_OP1, lhs, words);
        write_operand_be(pka, ARITH_OP2, rhs, words);
        write_operand_be(pka, ARITH_MODULUS, modulus, words);
    }
    pka_run(pka, poisoned, mode)?;
    unsafe { read_operand_be(pka, ARITH_RESULT, out) };
    Ok(())
}

fn mod_mul_enabled(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    lhs: &[u8],
    rhs: &[u8],
    modulus: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorKind> {
    let bytes = modulus.len();
    let out = out.get_mut(..bytes).ok_or(ErrorKind::Length)?;
    let words = bytes.div_ceil(4);
    unsafe {
        ram_w(pka, ARITH_NB_BITS, (bytes * 8) as u32);
        write_operand_be(pka, ARITH_OP1, lhs, words);
        write_operand_be(pka, ARITH_OP2, rhs, words);
    }
    pka_run(pka, poisoned, MODE_ARITH_MUL)?;
    let mut product = Zeroizing::new([0u8; MAX_MODEXP_BYTES]);
    let product = product.get_mut(..words * 8).ok_or(ErrorKind::Backend)?;
    unsafe { read_operand_be(pka, ARITH_RESULT, product) };

    unsafe {
        ram_w(pka, MODRED_OP_NB_BITS, (bytes * 16) as u32);
        ram_w(pka, MODRED_MOD_NB_BITS, (bytes * 8) as u32);
        write_operand_be(pka, ARITH_OP1, product, words * 2);
        write_operand_be(pka, ARITH_OP2, modulus, words);
    }
    pka_run(pka, poisoned, MODE_MOD_REDUCE)?;
    unsafe { read_operand_be(pka, ARITH_RESULT, out) };
    Ok(())
}

pub(super) fn modexp(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    base: &[u8],
    exp: &[u8],
    modulus: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorKind> {
    let op_bytes = modulus.len();
    let out = out.get_mut(..op_bytes).ok_or(ErrorKind::Length)?;
    pka_enable(pka, poisoned)?;
    let op_words = op_bytes.div_ceil(4);
    let mod_bits = bit_len_be(modulus);
    let exp_bits = bit_len_be(exp);
    let exp_words = (exp_bits as usize).div_ceil(32);

    unsafe {
        ram_w(pka, MODEXP_OP_NB_BITS, mod_bits);
        ram_w(pka, MODEXP_EXP_NB_BITS, exp_bits);
        write_operand_be(pka, MODEXP_BASE, base, op_words);
        write_operand_be(pka, MODEXP_EXPONENT, exp, exp_words);
        write_operand_be(pka, MODEXP_MODULUS, modulus, op_words);
    }
    pka_run(pka, poisoned, MODE_MODULAR_EXP)?;
    let result = if unsafe { ram_r(pka, MODEXP_ERROR) } != 0 {
        Err(ErrorKind::Backend)
    } else {
        unsafe { read_operand_be(pka, MODEXP_RESULT, out) };
        Ok(())
    };
    clear_ram(pka);
    result
}

pub(super) fn p256_valid_point(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    point: &[u8; 64],
) -> Result<bool, ErrorKind> {
    let x = &point[..32];
    let y = &point[32..];
    if x >= &P256_P[..] || y >= &P256_P[..] {
        return Ok(false);
    }
    pka_enable(pka, poisoned)?;
    let mut lhs = Zeroizing::new([0u8; 32]);
    let mut x2 = Zeroizing::new([0u8; 32]);
    let mut x3 = Zeroizing::new([0u8; 32]);
    let mut ax = Zeroizing::new([0u8; 32]);
    let mut rhs = Zeroizing::new([0u8; 32]);

    let result = (|| {
        mod_mul_enabled(pka, poisoned, y, y, &P256_P, &mut lhs[..])?;
        mod_mul_enabled(pka, poisoned, x, x, &P256_P, &mut x2[..])?;
        mod_mul_enabled(pka, poisoned, &x2[..], x, &P256_P, &mut x3[..])?;
        mod_mul_enabled(pka, poisoned, &P256_A_POS, x, &P256_P, &mut ax[..])?;
        modular_binary_enabled(
            pka,
            poisoned,
            &x3[..],
            &ax[..],
            &P256_P,
            &mut rhs[..],
            MODE_MOD_ADD,
        )?;
        modular_binary_enabled(
            pka,
            poisoned,
            &rhs[..],
            &P256_B,
            &P256_P,
            &mut x3[..],
            MODE_MOD_ADD,
        )?;
        Ok(lhs.as_slice() == x3.as_slice())
    })();
    if !*poisoned {
        clear_ram(pka);
    }
    result
}

pub(super) fn p256_scalar_mul(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    scalar: &[u8; 32],
    point_xy: &[u8; 64],
    out_xy: &mut [u8; 64],
) -> Result<(), ErrorKind> {
    pka_enable(pka, poisoned)?;
    unsafe {
        ram_w(pka, ECCMUL_EXP_NB_BITS, 256);
        ram_w(pka, ECCMUL_OP_NB_BITS, 256);
        ram_w(pka, ECCMUL_A_SIGN, 0);
        write_operand_be(pka, ECCMUL_A_COEFF, &P256_A_POS, 8);
        write_operand_be(pka, ECCMUL_B_COEFF, &P256_B, 8);
        write_operand_be(pka, ECCMUL_MOD_P, &P256_P, 8);
        write_operand_be(pka, ECCMUL_K, scalar, 8);
        write_operand_be(pka, ECCMUL_PX, &point_xy[..32], 8);
        write_operand_be(pka, ECCMUL_PY, &point_xy[32..], 8);
        write_operand_be(pka, ECCMUL_N, &P256_N, 8);
    }
    let run = pka_run(pka, poisoned, MODE_ECC_MUL);
    let result = match run {
        Ok(()) if unsafe { ram_r(pka, ECCMUL_OUT_ERROR) } == ECDSA_VALID_MAGIC => {
            unsafe {
                read_operand_be(pka, ECCMUL_OUT_X, &mut out_xy[..32]);
                read_operand_be(pka, ECCMUL_OUT_Y, &mut out_xy[32..]);
            }
            Ok(())
        }
        _ => Err(ErrorKind::Backend),
    };
    if !*poisoned {
        clear_ram(pka);
    }
    result
}

pub(super) fn p256_public(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    scalar: &[u8; 32],
) -> Result<[u8; 64], ErrorKind> {
    let mut base = [0u8; 64];
    base[..32].copy_from_slice(&P256_GX);
    base[32..].copy_from_slice(&P256_GY);
    let mut point = [0u8; 64];
    p256_scalar_mul(pka, poisoned, scalar, &base, &mut point)?;
    if !p256_valid_point(pka, poisoned, &point)? {
        return Err(ErrorKind::Backend);
    }
    Ok(point)
}

pub(super) fn ecdsa_p256_verify(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    public_key: &[u8; 64],
    signature: &[u8; 64],
    hash: &[u8; 32],
) -> Result<bool, ErrorKind> {
    if !p256_valid_point(pka, poisoned, public_key)? {
        return Ok(false);
    }
    pka_enable(pka, poisoned)?;
    unsafe {
        ram_w(pka, W_ORDER_NB_BITS, 256);
        ram_w(pka, W_MOD_NB_BITS, 256);
        ram_w(pka, W_A_SIGN, 1);
        write_operand_be(pka, W_A_COEFF, &P256_A_ABS, 8);
        write_operand_be(pka, W_MOD_P, &P256_P, 8);
        write_operand_be(pka, W_GX, &P256_GX, 8);
        write_operand_be(pka, W_GY, &P256_GY, 8);
        write_operand_be(pka, W_QX, &public_key[..32], 8);
        write_operand_be(pka, W_QY, &public_key[32..], 8);
        write_operand_be(pka, W_SIG_R, &signature[..32], 8);
        write_operand_be(pka, W_SIG_S, &signature[32..], 8);
        write_operand_be(pka, W_HASH, hash, 8);
        write_operand_be(pka, W_ORDER_N, &P256_N, 8);
    }
    pka_run(pka, poisoned, MODE_ECDSA_VERIFY)?;
    let valid = unsafe { ram_r(pka, W_RESULT) } == ECDSA_VALID_MAGIC;
    clear_ram(pka);
    Ok(valid)
}

pub(super) fn ecdsa_p256_sign(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    d: &[u8; 32],
    hash: &[u8; 32],
    nonce: &[u8; 32],
    signature: &mut [u8; 64],
) -> Result<SignOutcome, ErrorKind> {
    pka_enable(pka, poisoned)?;
    unsafe {
        ram_w(pka, SIGN_ORDER_NB_BITS, 256);
        ram_w(pka, SIGN_MOD_NB_BITS, 256);
        ram_w(pka, SIGN_A_SIGN, 1);
        write_operand_be(pka, SIGN_A_COEFF, &P256_A_ABS, 8);
        write_operand_be(pka, SIGN_B_COEFF, &P256_B, 8);
        write_operand_be(pka, SIGN_MOD_P, &P256_P, 8);
        write_operand_be(pka, SIGN_K, nonce, 8);
        write_operand_be(pka, SIGN_GX, &P256_GX, 8);
        write_operand_be(pka, SIGN_GY, &P256_GY, 8);
        write_operand_be(pka, SIGN_HASH_Z, hash, 8);
        write_operand_be(pka, SIGN_PRIV_D, d, 8);
        write_operand_be(pka, SIGN_ORDER_N, &P256_N, 8);
    }
    let outcome = match pka_run(pka, poisoned, MODE_ECDSA_SIGN) {
        Err(e) => Err(e),
        Ok(()) => match unsafe { ram_r(pka, SIGN_OUT_ERROR) } {
            ECDSA_VALID_MAGIC => {
                unsafe {
                    read_operand_be(pka, SIGN_OUT_R, &mut signature[..32]);
                    read_operand_be(pka, SIGN_OUT_S, &mut signature[32..]);
                }
                Ok(SignOutcome::Signed)
            }
            SIGN_R_ZERO | SIGN_S_ZERO => Ok(SignOutcome::ZeroComponent),
            _ => Err(ErrorKind::Backend),
        },
    };
    if !*poisoned {
        clear_ram(pka);
    }
    outcome
}

pub(super) struct Field<'a> {
    pka: &'a RegisterBlock,
    poisoned: &'a mut bool,
}

impl<'a> Field<'a> {
    pub(super) fn new(pka: &'a RegisterBlock, poisoned: &'a mut bool) -> Self {
        Self { pka, poisoned }
    }
}

impl Drop for Field<'_> {
    fn drop(&mut self) {
        if !*self.poisoned {
            clear_ram(self.pka);
        }
    }
}

impl Field25519 for Field<'_> {
    fn add(&mut self, a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        pka_enable(self.pka, self.poisoned)?;
        modular_binary_enabled(self.pka, self.poisoned, a, b, &P25519, out, MODE_MOD_ADD)
    }

    fn sub(&mut self, a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        pka_enable(self.pka, self.poisoned)?;
        modular_binary_enabled(self.pka, self.poisoned, a, b, &P25519, out, MODE_MOD_SUB)
    }

    fn mul(&mut self, a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        pka_enable(self.pka, self.poisoned)?;
        mod_mul_enabled(self.pka, self.poisoned, a, b, &P25519, out)
    }

    fn inv(&mut self, z: &[u8; 32], exp: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        modexp(self.pka, self.poisoned, z, exp, &P25519, out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operand_reads_preserve_byte_order_at_every_width() {
        let bytes: [u8; MAX_MODEXP_BYTES] = core::array::from_fn(|i| i as u8);
        for width in 0..=bytes.len() {
            let mut out = [0; MAX_MODEXP_BYTES];
            let mut reads = 0;
            unpack_operand(&mut out[..width], |index| {
                assert_eq!(index, reads);
                reads += 1;
                let end = bytes.len() - 4 * index;
                u32::from_be_bytes(bytes[end - 4..end].try_into().unwrap())
            });
            assert_eq!(reads, width.div_ceil(4));
            assert_eq!(out[..width], bytes[bytes.len() - width..]);
        }
    }
}
