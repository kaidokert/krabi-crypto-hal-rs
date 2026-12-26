//! STM32L562 PKA v1 backend (RM0438).
//!
//! Operand RAM starts at `PKA_base + 0x400`, derived from the PAC register
//! block pointer so Secure and Non-secure aliases match automatically.

use krabi_crypto_hal::ErrorKind;
use zeroize::Zeroizing;

use super::SignOutcome;
use crate::chip::pac::pka::RegisterBlock;
use crate::p256::{P256_A_ABS, P256_B, P256_GX, P256_GY, P256_N, P256_P};
use crate::x25519::{Field25519, P25519};

pub(super) const MAX_MODEXP_BYTES: usize = 384; // 3072-bit

const PKA_POLLS: usize = 20_000_000;
const BUSY: u32 = 1 << 16;
const DONE: u32 = 1 << 17;
const FAULT: u32 = (1 << 19) | (1 << 20);

const MODE_EXP: u32 = 0x00;
const MODE_ARITH_MUL: u32 = 0x0b;
const MODE_MOD_REDUCE: u32 = 0x0d;
const MODE_MOD_ADD: u32 = 0x0e;
const MODE_MOD_SUB: u32 = 0x0f;
const MODE_ECC_MUL: u32 = 0x20;
const MODE_ECDSA_SIGN: u32 = 0x24;
const MODE_ECDSA_VERIFY: u32 = 0x26;
const MODE_POINT_CHECK: u32 = 0x28;

const ARITH_LEFT: usize = 0x8b4;
const ARITH_RIGHT: usize = 0xa44;
const ARITH_OUT: usize = 0xbd0;
const ARITH_MOD: usize = 0xd5c;

#[inline(always)]
fn ram_base(pka: &RegisterBlock) -> *mut u8 {
    core::ptr::from_ref(pka).cast::<u8>().cast_mut()
}

#[inline(always)]
unsafe fn ram_w(pka: &RegisterBlock, byte_offset: usize, value: u32) {
    // SAFETY: Caller passes an aligned offset within PKA RAM (`0x400..0x11F8`).
    unsafe { core::ptr::write_volatile(ram_base(pka).add(byte_offset).cast::<u32>(), value) }
}

#[inline(always)]
unsafe fn ram_r(pka: &RegisterBlock, byte_offset: usize) -> u32 {
    // SAFETY: Caller passes an aligned offset within PKA RAM (`0x400..0x11F8`).
    unsafe { core::ptr::read_volatile(ram_base(pka).add(byte_offset).cast::<u32>()) }
}

fn clear_ram(pka: &RegisterBlock) {
    for i in 0..894 {
        unsafe { ram_w(pka, 0x400 + 4 * i, 0) };
    }
}

fn put(pka: &RegisterBlock, offset: usize, bytes: &[u8]) {
    for (i, chunk) in bytes.rchunks(4).enumerate() {
        let mut word = [0u8; 4];
        word[4 - chunk.len()..].copy_from_slice(chunk);
        unsafe { ram_w(pka, offset + 4 * i, u32::from_be_bytes(word)) };
    }
}

fn get(pka: &RegisterBlock, offset: usize, out: &mut [u8]) {
    for (i, chunk) in out.rchunks_mut(4).enumerate() {
        let word = unsafe { ram_r(pka, offset + 4 * i) }.to_be_bytes();
        chunk.copy_from_slice(&word[4 - chunk.len()..]);
    }
}

fn curve(pka: &RegisterBlock) {
    unsafe {
        ram_w(pka, 0x404, 256);
        ram_w(pka, 0x408, 1); // a = -3
    }
    put(pka, 0x40c, &P256_A_ABS);
    put(pka, 0x460, &P256_P);
}

fn enable_pka(pka: &RegisterBlock) -> Result<(), ErrorKind> {
    for _ in 0..PKA_POLLS {
        // EN writes are ignored while reset clears PKA RAM.
        pka.cr().write(|w| unsafe { w.bits(1) });
        if pka.cr().read().bits() & 1 != 0 && pka.sr().read().bits() & BUSY == 0 {
            return Ok(());
        }
    }
    pka.cr().write(|w| unsafe { w.bits(0) });
    Err(ErrorKind::Backend)
}

/// Abort any running command and zero all of PKA RAM.
///
/// Clearing `EN` aborts a command in progress. Returns `false` if the PKA does
/// not come back idle; RAM may then hold operands until an RCC reset.
pub(super) fn wipe(pka: &RegisterBlock) -> bool {
    pka.cr().write(|w| unsafe { w.bits(0) });
    let idle = enable_pka(pka).is_ok();
    if idle {
        clear_ram(pka);
    }
    pka.clrfr().write(|w| unsafe { w.bits(DONE | FAULT) });
    pka.cr().write(|w| unsafe { w.bits(0) });
    idle
}

fn command<T>(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    mode: u32,
    load: impl FnOnce(),
    read_result: impl FnOnce() -> T,
) -> Result<T, ErrorKind> {
    if *poisoned {
        return Err(ErrorKind::Poisoned);
    }
    *poisoned = true;
    enable_pka(pka)?;
    pka.clrfr().write(|w| unsafe { w.bits(DONE | FAULT) });
    clear_ram(pka);
    load();
    pka.cr().write(|w| unsafe { w.bits(1 | (mode << 8)) });
    pka.cr().write(|w| unsafe { w.bits(3 | (mode << 8)) });
    for _ in 0..PKA_POLLS {
        let status = pka.sr().read().bits();
        if status & BUSY == 0 && status & (DONE | FAULT) != 0 {
            let output = if status & FAULT == 0 {
                Ok(read_result())
            } else {
                Err(ErrorKind::Backend)
            };
            clear_ram(pka);
            pka.clrfr().write(|w| unsafe { w.bits(DONE | FAULT) });
            pka.cr().write(|w| unsafe { w.bits(0) });
            *poisoned = output.is_err();
            return output;
        }
    }
    // Never touch operand RAM while the sequencer may still be busy; `wipe`
    // aborts it before clearing.
    pka.cr().write(|w| unsafe { w.bits(0) });
    Err(ErrorKind::Backend)
}

pub(super) fn p256_valid_point(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    point: &[u8; 64],
) -> Result<bool, ErrorKind> {
    if point[..32] >= P256_P[..] || point[32..] >= P256_P[..] {
        return Ok(false);
    }
    command(
        pka,
        poisoned,
        MODE_POINT_CHECK,
        || {
            curve(pka);
            put(pka, 0x7fc, &P256_B);
            put(pka, 0x55c, &point[..32]);
            put(pka, 0x5b0, &point[32..]);
        },
        || unsafe { ram_r(pka, 0x400) } == 0,
    )
}

pub(super) fn p256_scalar_mul(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    scalar: &[u8; 32],
    point_xy: &[u8; 64],
    out_xy: &mut [u8; 64],
) -> Result<(), ErrorKind> {
    command(
        pka,
        poisoned,
        MODE_ECC_MUL,
        || {
            curve(pka);
            unsafe { ram_w(pka, 0x400, 256) };
            put(pka, 0x508, scalar);
            put(pka, 0x55c, &point_xy[..32]);
            put(pka, 0x5b0, &point_xy[32..]);
        },
        || {
            get(pka, 0x55c, &mut out_xy[..32]);
            get(pka, 0x5b0, &mut out_xy[32..]);
        },
    )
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
    command(
        pka,
        poisoned,
        MODE_ECDSA_VERIFY,
        || {
            unsafe {
                ram_w(pka, 0x404, 256);
                ram_w(pka, 0x4b4, 256);
                ram_w(pka, 0x45c, 1);
            }
            put(pka, 0x460, &P256_A_ABS);
            put(pka, 0x4b8, &P256_P);
            put(pka, 0x5e8, &P256_GX);
            put(pka, 0x63c, &P256_GY);
            put(pka, 0xf40, &public_key[..32]);
            put(pka, 0xf94, &public_key[32..]);
            put(pka, 0x1098, &signature[..32]);
            put(pka, 0xa44, &signature[32..]);
            put(pka, 0xfe8, hash);
            put(pka, 0xd5c, &P256_N);
            unsafe { ram_w(pka, 0x5b0, u32::MAX) };
        },
        || unsafe { ram_r(pka, 0x5b0) } == 0,
    )
}

pub(super) fn ecdsa_p256_sign(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    d: &[u8; 32],
    hash: &[u8; 32],
    nonce: &[u8; 32],
    signature: &mut [u8; 64],
) -> Result<SignOutcome, ErrorKind> {
    command(
        pka,
        poisoned,
        MODE_ECDSA_SIGN,
        || {
            curve(pka);
            unsafe { ram_w(pka, 0x400, 256) };
            put(pka, 0x508, nonce);
            put(pka, 0x55c, &P256_GX);
            put(pka, 0x5b0, &P256_GY);
            put(pka, 0xde8, hash);
            put(pka, 0xe3c, d);
            put(pka, 0xe94, &P256_N);
        },
        || match unsafe { ram_r(pka, 0xee8) } {
            0 => {
                get(pka, 0x700, &mut signature[..32]);
                get(pka, 0x754, &mut signature[32..]);
                Ok(SignOutcome::Signed)
            }
            // RM0438 Table 264: 1 and 2 mean r == 0 or s == 0.
            1 | 2 => Ok(SignOutcome::ZeroComponent),
            _ => Err(ErrorKind::Backend),
        },
    )?
}

pub(super) fn modexp(
    pka: &RegisterBlock,
    poisoned: &mut bool,
    base: &[u8],
    exp: &[u8],
    modulus: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorKind> {
    let start = exp
        .iter()
        .position(|&byte| byte != 0)
        .ok_or(ErrorKind::Backend)?;
    let exp_bits = ((exp.len() - start) * 8) as u32 - exp[start].leading_zeros();
    let mod_bits = (modulus.len() * 8) as u32 - modulus[0].leading_zeros();
    command(
        pka,
        poisoned,
        MODE_EXP,
        || {
            unsafe {
                ram_w(pka, 0x400, exp_bits);
                ram_w(pka, 0x404, mod_bits);
            }
            put(pka, 0xa44, base);
            put(pka, 0xbd0, exp);
            put(pka, 0xd5c, modulus);
        },
        || get(pka, 0x724, out),
    )
}

pub(super) struct Field<'a> {
    pka: &'a RegisterBlock,
    poisoned: &'a mut bool,
}

impl<'a> Field<'a> {
    pub(super) fn new(pka: &'a RegisterBlock, poisoned: &'a mut bool) -> Self {
        Self { pka, poisoned }
    }

    fn binary(&mut self, mode: u32, a: &[u8], b: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        let pka = self.pka;
        command(
            pka,
            self.poisoned,
            mode,
            || {
                unsafe { ram_w(pka, 0x404, 256) };
                put(pka, ARITH_LEFT, a);
                put(pka, ARITH_RIGHT, b);
                put(pka, ARITH_MOD, &P25519);
            },
            || get(pka, ARITH_OUT, out),
        )
    }
}

impl Field25519 for Field<'_> {
    fn add(&mut self, a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        self.binary(MODE_MOD_ADD, a, b, out)
    }

    fn sub(&mut self, a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        self.binary(MODE_MOD_SUB, a, b, out)
    }

    fn mul(&mut self, a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        let mut product = Zeroizing::new([0u8; 64]);
        self.binary(MODE_ARITH_MUL, a, b, &mut product[..])?;
        let pka = self.pka;
        command(
            pka,
            self.poisoned,
            MODE_MOD_REDUCE,
            || {
                unsafe {
                    ram_w(pka, 0x400, 512);
                    ram_w(pka, 0x404, 256);
                }
                put(pka, ARITH_LEFT, &product[..]);
                put(pka, ARITH_RIGHT, &P25519);
            },
            || get(pka, ARITH_OUT, out),
        )
    }

    fn inv(&mut self, z: &[u8; 32], exp: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        modexp(self.pka, self.poisoned, z, exp, &P25519, out)
    }
}
