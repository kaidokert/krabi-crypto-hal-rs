//! Hardware TRNG adapter for the NXP LPC55S6x `RNG` peripheral (Rev 1B).
//!
//! Runs the UM11126 §48.14.5 / NXP `fsl_rng.c` startup CHI-squared online
//! quality test (`MAX_CHI_SQUARED <= 4`, adjusting `COUNTER_CFG.SHIFT4X` up to
//! 7 if needed), waits for the full 31-cycle entropy refill (`REFRESH_CNT >= 31`)
//! and checks `MAX_CHI_SQUARED` on every read, and enforces a continuous
//! repetition check persisted across adapter reconstructions.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use krabi_crypto_hal::ErrorKind;
use lpc55_pac::RNG;
use rand_core::{TryCryptoRng, TryRng};
use zeroize::{Zeroize, Zeroizing};

/// Full entropy refill count required before reading `RANDOM_NUMBER`
/// (UM11126 §48.14.7 / NXP `fsl_rng.c`).
const MIN_REFRESH_CNT: u8 = 31;
/// Maximum accepted CHI-squared value (matching NXP `fsl_rng.c`).
const MAX_CHI_SQUARED: u8 = 4;
/// Maximum `COUNTER_CFG.SHIFT4X` value supported by the 3-bit field.
const MAX_SHIFT4X: u8 = 7;
/// Bounded spin limit for a single entropy refill wait.
const SPIN_LIMIT: usize = 500_000;
/// Maximum warmup words consumed per `SHIFT4X` step while waiting for the
/// `RANDOM_NUMBER` online CHI-squared accumulator to report a sample.
const STARTUP_WORD_LIMIT: usize = 64;

/// Persistent repetition-check history across `free()` + `new()`.
static PREVIOUS_SEEN: AtomicBool = AtomicBool::new(false);
static PREVIOUS_WORD: AtomicU32 = AtomicU32::new(0);

/// Hardware true-random generator owning the LPC55S6x `RNG` peripheral
/// (targeting Rev 1B silicon).
///
/// The caller must enable the `RNG` peripheral clock (`SYSCON.AHBCLKCTRL2`)
/// and power on the analog RNG (`PMC.PDRUNCFG0`) before constructing this
/// adapter.
///
/// [`Lpc55Rng::new`] runs the hardware CHI-squared startup qualification. If
/// qualification fails, or if any subsequent refill/health/repetition check
/// fails, the adapter enters a poisoned state: all reads return
/// [`ErrorKind::Poisoned`] and [`free`](Self::free) returns `Err(self)`.
pub struct Lpc55Rng {
    peripheral: RNG,
    poisoned: bool,
}

impl Lpc55Rng {
    /// Create a TRNG adapter owning the enabled `RNG` peripheral and run
    /// startup CHI-squared entropy qualification.
    ///
    /// If qualification fails to converge within the bounded timeout and
    /// `SHIFT4X` range, the returned adapter is poisoned and subsequent reads
    /// return [`ErrorKind::Poisoned`].
    pub fn new(peripheral: RNG) -> Self {
        let mut rng = Self {
            peripheral,
            poisoned: false,
        };
        if !rng.qualify_startup() {
            rng.poisoned = true;
        }
        rng
    }

    /// Release the underlying `RNG` peripheral, or return `Err(self)` if a
    /// health-check or timeout fault poisoned the generator.
    pub fn free(self) -> Result<RNG, Self> {
        if self.poisoned {
            Err(self)
        } else {
            Ok(self.peripheral)
        }
    }

    /// Wait for the full 31-cycle entropy refill before reading `RANDOM_NUMBER`.
    fn wait_refill(&self) -> bool {
        for _ in 0..SPIN_LIMIT {
            if self.peripheral.counter_val.read().refresh_cnt().bits() >= MIN_REFRESH_CNT {
                return true;
            }
        }
        false
    }

    /// Run UM11126 §48.14.5 / NXP `fsl_rng.c` startup CHI-squared qualification
    /// for Rev 1B silicon.
    fn qualify_startup(&mut self) -> bool {
        // DATA_SEL = 2 (0b10) selects `RANDOM_NUMBER` as the online CHI-squared
        // test source. The accumulator advances as `RANDOM_NUMBER` words are
        // consumed, so we drain bounded warmup words until MIN <= MAX.
        const DATA_SEL_RANDOM_NUMBER: u8 = 2;

        loop {
            // Deactivate before changing DATA_SEL, then activate CHI-squared test.
            self.peripheral.online_test_cfg.write(|w| unsafe {
                w.activate()
                    .clear_bit()
                    .data_sel()
                    .bits(DATA_SEL_RANDOM_NUMBER)
            });
            self.peripheral.online_test_cfg.write(|w| unsafe {
                w.activate()
                    .set_bit()
                    .data_sel()
                    .bits(DATA_SEL_RANDOM_NUMBER)
            });

            // Consume warmup words until initial CHI-squared accumulation completes
            // (MIN_CHI_SQUARED <= MAX_CHI_SQUARED).
            let mut accumulated = false;
            for _ in 0..STARTUP_WORD_LIMIT {
                if !self.wait_refill() {
                    return false;
                }
                let _ = self.peripheral.random_number.read().bits();
                let val = self.peripheral.online_test_val.read();
                if val.min_chi_squared().bits() <= val.max_chi_squared().bits() {
                    accumulated = true;
                    break;
                }
            }
            if !accumulated {
                return false;
            }

            if self
                .peripheral
                .online_test_val
                .read()
                .max_chi_squared()
                .bits()
                <= MAX_CHI_SQUARED
            {
                return true;
            }

            // Quality threshold not met: deactivate and step SHIFT4X up to MAX_SHIFT4X.
            self.peripheral
                .online_test_cfg
                .modify(|_, w| w.activate().clear_bit());
            let shift = self.peripheral.counter_cfg.read().shift4x().bits();
            if shift >= MAX_SHIFT4X {
                return false;
            }
            self.peripheral
                .counter_cfg
                .modify(|_, w| unsafe { w.shift4x().bits(shift + 1) });
        }
    }

    fn next_checked_word(&mut self) -> Result<u32, ErrorKind> {
        if self.poisoned {
            return Err(ErrorKind::Poisoned);
        }

        if !self.wait_refill() {
            self.poisoned = true;
            return Err(ErrorKind::Backend);
        }

        // Verify online CHI-squared health before releasing the word.
        let val = self.peripheral.online_test_val.read();
        if val.min_chi_squared().bits() > val.max_chi_squared().bits()
            || val.max_chi_squared().bits() > MAX_CHI_SQUARED
        {
            self.poisoned = true;
            return Err(ErrorKind::Backend);
        }

        let word = self.peripheral.random_number.read().bits();
        if PREVIOUS_SEEN.load(Ordering::Relaxed) && PREVIOUS_WORD.load(Ordering::Relaxed) == word {
            self.poisoned = true;
            return Err(ErrorKind::Backend);
        }
        PREVIOUS_WORD.store(word, Ordering::Relaxed);
        PREVIOUS_SEEN.store(true, Ordering::Relaxed);
        Ok(word)
    }
}

impl TryRng for Lpc55Rng {
    type Error = ErrorKind;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.next_checked_word()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = Zeroizing::new([0u8; 8]);
        self.try_fill_bytes(&mut buf[..])?;
        Ok(u64::from_le_bytes(*buf))
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        for chunk in dest.chunks_mut(4) {
            match self.next_checked_word() {
                Ok(word) => {
                    let bytes = Zeroizing::new(word.to_le_bytes());
                    chunk.copy_from_slice(&bytes[..chunk.len()]);
                }
                Err(err) => {
                    dest.zeroize();
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

impl TryCryptoRng for Lpc55Rng {}
