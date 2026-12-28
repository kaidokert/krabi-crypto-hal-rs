//! Hardware `CASPER` coprocessor adapter for modular exponentiation and
//! multi-precision Montgomery multiplication on NXP LPC55S6x.
//!
//! Uses CASPER's two interleaved 4 KB SRAMX banks (`0x0400_0000..0x0400_1000`
//! and `0x0400_4000..0x0400_5000`) for 64x64->128-bit hardware MAC operations
//! (`Mul6464NoSum` and `Mul6464FullSum`) and scrubs both banks on every return
//! path and on `Drop`.

use core::mem::ManuallyDrop;
use core::sync::atomic::{Ordering, compiler_fence};

use cortex_m::asm::dsb;

use krabi_crypto_hal::alg::PublicExp;
use krabi_crypto_hal::{ErrorKind, ErrorType, ModExp};
use lpc55_pac::CASPER;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::Zeroize;

/// Base address of CASPER's low-word 4 KB SRAMX bank (SRAMX0: `0x0400_0000..0x0400_1000`).
const CASPER_RAM_LO_BASE: usize = 0x0400_0000;
/// Base address of CASPER's high-word 4 KB SRAMX bank (SRAMX1: `0x0400_4000..0x0400_5000`).
const CASPER_RAM_HI_BASE: usize = 0x0400_4000;
/// Number of 64-bit dwords across the two interleaved 4 KB CASPER SRAMX banks.
const CASPER_RAM_DWORDS: usize = 1024;

/// Minimum supported modulus width in bytes (256-bit).
const MIN_MODULUS: usize = 32;
/// Maximum supported modulus width in bytes (4096-bit).
const MAX_MODULUS: usize = 512;
/// Maximum 64-bit limbs for 4096-bit operands.
const MAX_LIMBS: usize = MAX_MODULUS / 8;

/// CASPER opcode: `r = a * b` (64x64 -> 128, no accumulation).
const OP_MUL6464_NOSUM: u32 = 0x01;
/// CASPER opcode: `c, r = r + a * b` (64x64 -> 128, full sum into result).
const OP_MUL6464_FULLSUM: u32 = 0x03;

const SPIN_LIMIT: usize = 500_000;

/// Hardware `CASPER` machine owning the LPC55S6x `CASPER` peripheral.
///
/// The caller must enable the `CASPER` AHB clock (`SYSCON.AHBCLKCTRL2`),
/// release its reset (`SYSCON.PRESETCTRL2`), and reserve both interleaved 4 KB
/// CASPER SRAMX banks (`0x0400_0000..0x0400_1000` and
/// `0x0400_4000..0x0400_5000`) exclusively for this adapter while it is active.
pub struct Lpc55Casper {
    peripheral: ManuallyDrop<CASPER>,
    poisoned: bool,
}

impl Lpc55Casper {
    /// Create a CASPER adapter owning the enabled `CASPER` peripheral.
    ///
    /// # Safety
    ///
    /// Both interleaved 4 KB CASPER SRAMX banks (`0x0400_0000..0x0400_1000`
    /// and `0x0400_4000..0x0400_5000`) must be exclusively reserved for this
    /// adapter for its entire lifetime (not used by the linker, stack, DMA, or
    /// another core), and those non-secure addresses must be accessible in the
    /// current TrustZone security state (the Secure alias at `0x1400_0000` is
    /// not used).
    pub unsafe fn new(peripheral: CASPER) -> Self {
        let mut casper = Self {
            peripheral: ManuallyDrop::new(peripheral),
            poisoned: false,
        };
        casper.scrub_ram();
        casper
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Scrub CASPER RAM and release the underlying `CASPER` peripheral, or
    /// return `Err(self)` if a timeout fault poisoned the coprocessor.
    pub fn free(mut self) -> Result<CASPER, Self> {
        if self.poisoned {
            return Err(self);
        }
        self.scrub_ram();
        // SAFETY: `self` is forgotten immediately after taking `peripheral`,
        // so `Drop` will not run or touch `peripheral` again.
        let peripheral = unsafe { ManuallyDrop::take(&mut self.peripheral) };
        core::mem::forget(self);
        Ok(peripheral)
    }

    /// Zero both interleaved 4 KB CASPER SRAMX banks (`0x0400_0000..0x0400_1000`
    /// and `0x0400_4000..0x0400_5000`). Skipped if the coprocessor is poisoned,
    /// because a hung CASPER may still be accessing SRAMX.
    pub(crate) fn scrub_ram(&mut self) {
        if self.poisoned {
            return;
        }
        self.peripheral.ctrl1.write(|w| unsafe { w.bits(0) });
        self.peripheral.status.write(|w| w.done().set_bit());
        compiler_fence(Ordering::SeqCst);
        dsb();
        for dword in 0..CASPER_RAM_DWORDS {
            Self::write_dword(dword, 0);
        }
        dsb();
        compiler_fence(Ordering::SeqCst);
    }

    #[inline]
    fn write_dword(dword_idx: usize, value: u64) {
        debug_assert!(dword_idx < CASPER_RAM_DWORDS);
        let lo_ptr = (CASPER_RAM_LO_BASE + dword_idx * 4) as *mut u32;
        let hi_ptr = (CASPER_RAM_HI_BASE + dword_idx * 4) as *mut u32;
        // SAFETY: `dword_idx < CASPER_RAM_DWORDS` lies strictly inside
        // CASPER's two 4 KB SRAMX banks (`0x0400_0000..0x0400_1000` and
        // `0x0400_4000..0x0400_5000`).
        unsafe {
            lo_ptr.write_volatile(value as u32);
            hi_ptr.write_volatile((value >> 32) as u32);
        }
    }

    #[inline]
    fn read_dword(dword_idx: usize) -> u64 {
        debug_assert!(dword_idx < CASPER_RAM_DWORDS);
        let lo_ptr = (CASPER_RAM_LO_BASE + dword_idx * 4) as *const u32;
        let hi_ptr = (CASPER_RAM_HI_BASE + dword_idx * 4) as *const u32;
        // SAFETY: `dword_idx < CASPER_RAM_DWORDS` lies strictly inside
        // CASPER's two 4 KB SRAMX banks.
        let (lo, hi) = unsafe { (lo_ptr.read_volatile(), hi_ptr.read_volatile()) };
        u64::from(lo) | (u64::from(hi) << 32)
    }

    #[inline]
    fn write_u64(word_offset: usize, value: u64) {
        debug_assert_eq!(word_offset & 1, 0);
        Self::write_dword(word_offset / 2, value);
    }

    #[inline]
    fn read_u64(word_offset: usize) -> u64 {
        debug_assert_eq!(word_offset & 1, 0);
        Self::read_dword(word_offset / 2)
    }

    /// Execute one CASPER instruction and wait for `STATUS.DONE`.
    fn run_op(
        &mut self,
        ab_word_off: usize,
        cd_word_off: usize,
        res_word_off: usize,
        iter_count: usize,
        opcode: u32,
    ) -> Result<(), ErrorKind> {
        if self.poisoned {
            return Err(ErrorKind::Poisoned);
        }
        let max_word_off = CASPER_RAM_DWORDS * 2;
        if !(1..=256).contains(&iter_count)
            || ab_word_off >= max_word_off
            || cd_word_off >= max_word_off
            || res_word_off >= max_word_off
            || (ab_word_off | cd_word_off | res_word_off) & 1 != 0
        {
            return Err(ErrorKind::InvalidInput);
        }

        let ctrl0 = ((ab_word_off as u32) << 2) | ((cd_word_off as u32) << 18);
        let ctrl1 = ((iter_count - 1) as u32) | (opcode << 8) | ((res_word_off as u32) << 18);

        compiler_fence(Ordering::Release);
        dsb();
        self.peripheral.status.write(|w| w.done().set_bit());
        self.peripheral.ctrl0.write(|w| unsafe { w.bits(ctrl0) });
        self.peripheral.ctrl1.write(|w| unsafe { w.bits(ctrl1) });

        for _ in 0..SPIN_LIMIT {
            let status = self.peripheral.status.read();
            if status.done().is_completed() {
                self.peripheral.status.write(|w| w.done().set_bit());
                dsb();
                compiler_fence(Ordering::Acquire);
                return Ok(());
            }
        }

        self.poisoned = true;
        self.peripheral.ctrl1.write(|w| unsafe { w.bits(0) });
        Err(ErrorKind::Backend)
    }

    /// Hardware Montgomery multiplication for `k` 64-bit limbs (`4 <= k <= 64`):
    /// computes `out = a * b * R^{-1} mod n` where `R = 2^(64*k)` and
    /// `n0_prime = -n[0]^{-1} mod 2^64`.
    ///
    /// Constant-time with respect to `a` and `b` for fixed `k`.
    pub(crate) fn mont_mul(
        &mut self,
        k: usize,
        a: &[u64],
        b: &[u64],
        n: &[u64],
        n0_prime: u64,
        out: &mut [u64],
    ) -> Result<(), ErrorKind> {
        debug_assert!((4..=MAX_LIMBS).contains(&k));
        debug_assert!(a.len() >= k && b.len() >= k && n.len() >= k && out.len() >= k);

        // CASPER RAM layout (32-bit word offsets, all even / 64-bit aligned):
        //   OFF_A: k dwords (2k words)
        //   OFF_B: k dwords (2k words)
        //   OFF_N: k dwords (2k words)
        //   OFF_M: 1 dword  (2 words)
        //   OFF_T: 2k + 2 dwords (4k + 4 words)
        let off_a = 0;
        let off_b = off_a + 2 * k;
        let off_n = off_b + 2 * k;
        let off_m = off_n + 2 * k;
        let off_t = off_m + 2;

        for i in 0..k {
            Self::write_u64(off_a + 2 * i, a[i]);
            Self::write_u64(off_b + 2 * i, b[i]);
            Self::write_u64(off_n + 2 * i, n[i]);
        }
        for i in 0..(2 * k + 2) {
            Self::write_u64(off_t + 2 * i, 0);
        }

        // Step 1: T = a * b (2k dwords).
        // In CASPER Mul6464, AB is the fixed 64-bit scalar and CD is the walking array.
        // T[i + k] is zero prior to iteration i, so Mul6464FullSum cannot carry past it.
        self.run_op(off_b, off_a, off_t, k, OP_MUL6464_NOSUM)?;
        for i in 1..k {
            self.run_op(off_b + 2 * i, off_a, off_t + 2 * i, k, OP_MUL6464_FULLSUM)?;
        }

        // Step 2: Montgomery reduction in place.
        for i in 0..k {
            let t_i = Self::read_u64(off_t + 2 * i);
            let m = t_i.wrapping_mul(n0_prime);
            Self::write_u64(off_m, m);
            // FullSum adds a 64-bit carry word c_high < 2^64 into T[i + k],
            // so T[i + k] overflowed iff new_top < old_top.
            let old_top = Self::read_u64(off_t + 2 * (i + k));
            self.run_op(off_m, off_n, off_t + 2 * i, k, OP_MUL6464_FULLSUM)?;
            let new_top = Self::read_u64(off_t + 2 * (i + k));
            let mut c = u64::from(new_top.overflowing_sub(old_top).1);
            for pos in (i + k + 1)..=(2 * k) {
                let (sum, overflow) = Self::read_u64(off_t + 2 * pos).overflowing_add(c);
                Self::write_u64(off_t + 2 * pos, sum);
                c = u64::from(overflow);
            }
        }

        // Step 3: Conditional subtraction: if T[k..=2k] >= n, subtract n.
        let top = Self::read_u64(off_t + 2 * (2 * k));
        let mut diff = [0u64; MAX_LIMBS];
        let mut borrow = 0u64;
        for i in 0..k {
            let ti = Self::read_u64(off_t + 2 * (k + i));
            let (d1, b1) = ti.overflowing_sub(n[i]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[i] = d2;
            borrow = u64::from(b1) | u64::from(b2);
        }
        // Subtract n if top != 0 OR borrow == 0.
        let do_sub = !top.ct_eq(&0) | borrow.ct_eq(&0);
        for i in 0..k {
            let ti = Self::read_u64(off_t + 2 * (k + i));
            out[i] = u64::conditional_select(&ti, &diff[i], do_sub);
        }
        diff[..k].zeroize();
        Ok(())
    }

    /// Specialized 256-bit (4-limb) hardware Montgomery multiplication for P-256.
    pub(crate) fn mont_mul_4(
        &mut self,
        a: &[u64; 4],
        b: &[u64; 4],
        n: &[u64; 4],
        n0_prime: u64,
    ) -> Result<[u64; 4], ErrorKind> {
        let mut out = [0u64; 4];
        self.mont_mul(4, a, b, n, n0_prime, &mut out)?;
        Ok(out)
    }
}

impl Drop for Lpc55Casper {
    fn drop(&mut self) {
        self.scrub_ram();
    }
}

impl ErrorType for Lpc55Casper {
    type Error = ErrorKind;
}

impl ModExp<PublicExp> for Lpc55Casper {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), ErrorKind> {
        if self.poisoned {
            out.zeroize();
            return Err(ErrorKind::Poisoned);
        }

        let width = modulus.len();
        if !(MIN_MODULUS..=MAX_MODULUS).contains(&width)
            || out.len() != width
            || base.is_empty()
            || base.len() > width
            || exponent.is_empty()
            || exponent.len() > width
        {
            out.zeroize();
            return Err(ErrorKind::Length);
        }
        if modulus[0] == 0 || modulus[width - 1] & 1 == 0 || !below(base, modulus) {
            out.zeroize();
            return Err(ErrorKind::InvalidInput);
        }

        if exponent.iter().all(|&b| b == 0) {
            out.fill(0);
            out[width - 1] = 1;
            return Ok(());
        }

        let k = width.div_ceil(8);
        let mut n = [0u64; MAX_LIMBS];
        let mut base_limbs = [0u64; MAX_LIMBS];
        be_bytes_to_limbs(modulus, &mut n[..k]);
        be_bytes_to_limbs(base, &mut base_limbs[..k]);

        let n0_prime = mont_n0_prime(n[0]);

        let result = (|| {
            // Compute R^2 mod n via repeated modular doubling from 1 (2 * 64 * k doublings).
            let mut r2 = [0u64; MAX_LIMBS];
            r2[0] = 1;
            for _ in 0..(128 * k) {
                double_mod(&mut r2[..k], &n[..k]);
            }

            // Convert base and 1 into Montgomery domain.
            let mut base_m = [0u64; MAX_LIMBS];
            let mut acc = [0u64; MAX_LIMBS];
            let mut one = [0u64; MAX_LIMBS];
            one[0] = 1;
            self.mont_mul(
                k,
                &base_limbs[..k],
                &r2[..k],
                &n[..k],
                n0_prime,
                &mut base_m,
            )?;
            self.mont_mul(k, &one[..k], &r2[..k], &n[..k], n0_prime, &mut acc)?;

            // Binary square-and-multiply (PublicExp: exponent is public).
            let mut tmp = [0u64; MAX_LIMBS];
            let mut started = false;
            for &byte in exponent {
                for bit in (0..8).rev() {
                    if started {
                        self.mont_mul(k, &acc[..k], &acc[..k], &n[..k], n0_prime, &mut tmp)?;
                        acc[..k].copy_from_slice(&tmp[..k]);
                    }
                    if (byte >> bit) & 1 != 0 {
                        if started {
                            self.mont_mul(k, &acc[..k], &base_m[..k], &n[..k], n0_prime, &mut tmp)?;
                            acc[..k].copy_from_slice(&tmp[..k]);
                        } else {
                            acc[..k].copy_from_slice(&base_m[..k]);
                            started = true;
                        }
                    }
                }
            }

            // Convert back from Montgomery domain.
            self.mont_mul(k, &acc[..k], &one[..k], &n[..k], n0_prime, &mut tmp)?;
            limbs_to_be_bytes(&tmp[..k], out);
            if !below(out, modulus) {
                return Err(ErrorKind::Backend);
            }
            Ok(())
        })();

        self.scrub_ram();
        if result.is_err() {
            out.zeroize();
        }
        result
    }
}

/// Compute `-n0^{-1} mod 2^64` for odd `n0` using Newton-Raphson iteration.
pub(crate) const fn mont_n0_prime(n0: u64) -> u64 {
    let mut inv = 1u64;
    let mut i = 0;
    while i < 6 {
        inv = inv.wrapping_mul(2u64.wrapping_sub(n0.wrapping_mul(inv)));
        i += 1;
    }
    inv.wrapping_neg()
}

fn double_mod(a: &mut [u64], n: &[u64]) {
    let mut carry = 0u64;
    for limb in a.iter_mut() {
        let next_carry = *limb >> 63;
        *limb = (*limb << 1) | carry;
        carry = next_carry;
    }
    let mut borrow = 0u64;
    let mut diff = [0u64; MAX_LIMBS];
    for i in 0..a.len() {
        let (d1, b1) = a[i].overflowing_sub(n[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u64::from(b1 || b2);
    }
    if carry != 0 || borrow == 0 {
        a.copy_from_slice(&diff[..a.len()]);
    }
}

fn be_bytes_to_limbs(bytes: &[u8], limbs: &mut [u64]) {
    limbs.fill(0);
    for (idx, &b) in bytes.iter().rev().enumerate() {
        limbs[idx / 8] |= u64::from(b) << ((idx % 8) * 8);
    }
}

fn limbs_to_be_bytes(limbs: &[u64], out: &mut [u8]) {
    out.fill(0);
    for (idx, slot) in out.iter_mut().rev().enumerate() {
        *slot = (limbs[idx / 8] >> ((idx % 8) * 8)) as u8;
    }
}

/// `value < modulus`, reading a shorter `value` as left-padded with zeros.
fn below(value: &[u8], modulus: &[u8]) -> bool {
    let pad = modulus.len() - value.len();
    if modulus[..pad].iter().any(|&b| b != 0) {
        return true;
    }
    value.iter().cmp(modulus[pad..].iter()).is_lt()
}
