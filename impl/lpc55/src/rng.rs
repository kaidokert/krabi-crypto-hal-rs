//! Hardware TRNG adapter for the NXP LPC55S6x `RNG` peripheral (Rev 1B).
//!
//! Runs startup CHI-squared online quality qualification (`MAX_CHI_SQUARED <= 4`,
//! adjusting `COUNTER_CFG.SHIFT4X` up to 7 if needed), waits for the full
//! 31-cycle entropy refill (`REFRESH_CNT >= 31`) and verifies CHI-squared
//! quality on every read (requalifying once if `MAX_CHI_SQUARED` exceeds 4),
//! and enforces a continuous repetition check seeded from the discarded
//! startup warmup words.

use krabi_crypto_hal::ErrorKind;
use lpc55_pac::RNG;
use rand_core::{TryCryptoRng, TryRng};
use zeroize::{Zeroize, Zeroizing};

/// Full entropy refill count required before reading `RANDOM_NUMBER`.
const MIN_REFRESH_CNT: u8 = 31;
/// Maximum accepted CHI-squared value (`MAX_CHI_SQUARED` and `LIVE_CHI_SQUARED`).
const MAX_CHI_SQUARED: u8 = 4;
/// Maximum `COUNTER_CFG.SHIFT4X` value supported by the 3-bit field.
const MAX_SHIFT4X: u8 = 7;
/// Bounded spin limit for a single entropy refill wait.
const SPIN_LIMIT: usize = 500_000;
/// Maximum warmup words consumed per `SHIFT4X` step (256 words = 8,192 bits,
/// covering the 4,096-bit `RANDOM_NUMBER` CHI-squared window with margin).
const STARTUP_WORD_LIMIT: usize = 256;

/// Hardware true-random generator owning the LPC55S6x `RNG` peripheral
/// (targeting Rev 1B silicon).
///
/// The caller must enable the `RNG` peripheral clock (`SYSCON.AHBCLKCTRL2`)
/// and power on the analog RNG (`PMC.PDRUNCFG0`) before constructing this
/// adapter.
///
/// [`Lpc55Rng::new`] runs the hardware CHI-squared startup qualification. If
/// qualification fails, or if any subsequent refill/health/repetition check
/// fails, the adapter enters a poisoned state and all subsequent reads return
/// [`ErrorKind::Poisoned`].
pub struct Lpc55Rng {
    peripheral: RNG,
    previous_word: Zeroizing<u32>,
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
            previous_word: Zeroizing::new(0),
            poisoned: false,
        };
        match rng.qualify_startup() {
            Some(last_warmup) => *rng.previous_word = last_warmup,
            None => rng.poisoned = true,
        }
        rng
    }

    /// Release the underlying `RNG` peripheral.
    pub fn free(self) -> RNG {
        self.peripheral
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

    /// Run startup CHI-squared qualification on Rev 1B silicon starting from
    /// `SHIFT4X = 0`, returning the last discarded warmup word to seed the
    /// continuous repetition check.
    fn qualify_startup(&mut self) -> Option<u32> {
        self.peripheral
            .counter_cfg
            .modify(|_, w| unsafe { w.shift4x().bits(0) });
        self.qualify_from_current_shift()
    }

    /// Run CHI-squared qualification from the current `SHIFT4X` setting,
    /// stepping `SHIFT4X` up to `MAX_SHIFT4X` if `MAX_CHI_SQUARED` exceeds 4.
    fn qualify_from_current_shift(&mut self) -> Option<u32> {
        // DATA_SEL = 2 (0b10) selects `RANDOM_NUMBER` as the online CHI-squared
        // test source; drain bounded warmup words until MIN <= MAX.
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
            let mut last_word = 0u32;
            let mut accumulated = false;
            for _ in 0..STARTUP_WORD_LIMIT {
                if !self.wait_refill() {
                    return None;
                }
                last_word = self.peripheral.random_number.read().bits();
                let val = self.peripheral.online_test_val.read();
                if val.min_chi_squared().bits() <= val.max_chi_squared().bits() {
                    accumulated = true;
                    break;
                }
            }
            if !accumulated {
                return None;
            }

            if self
                .peripheral
                .online_test_val
                .read()
                .max_chi_squared()
                .bits()
                <= MAX_CHI_SQUARED
            {
                return Some(last_word);
            }

            // Quality threshold not met: deactivate and step SHIFT4X up to MAX_SHIFT4X.
            self.peripheral
                .online_test_cfg
                .modify(|_, w| w.activate().clear_bit());
            let shift = self.peripheral.counter_cfg.read().shift4x().bits();
            if shift >= MAX_SHIFT4X {
                return None;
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

        // Allow at most one requalification if MAX_CHI_SQUARED drifts above 4.
        for attempt in 0..2 {
            if !self.wait_refill() {
                self.poisoned = true;
                return Err(ErrorKind::Backend);
            }

            let word = self.peripheral.random_number.read().bits();

            // Check CHI-squared quality after reading so the test covers this word.
            let val = self.peripheral.online_test_val.read();
            let healthy = val.min_chi_squared().bits() <= val.max_chi_squared().bits()
                && val.max_chi_squared().bits() <= MAX_CHI_SQUARED
                && val.live_chi_squared().bits() <= MAX_CHI_SQUARED;
            if !healthy {
                if attempt == 0 {
                    self.peripheral
                        .online_test_cfg
                        .modify(|_, w| w.activate().clear_bit());
                    let shift = self.peripheral.counter_cfg.read().shift4x().bits();
                    if shift < MAX_SHIFT4X {
                        self.peripheral
                            .counter_cfg
                            .modify(|_, w| unsafe { w.shift4x().bits(shift + 1) });
                        if let Some(last_warmup) = self.qualify_from_current_shift() {
                            *self.previous_word = last_warmup;
                            continue;
                        }
                    }
                }
                self.poisoned = true;
                return Err(ErrorKind::Backend);
            }

            if *self.previous_word == word {
                self.poisoned = true;
                return Err(ErrorKind::Backend);
            }
            *self.previous_word = word;
            return Ok(word);
        }

        self.poisoned = true;
        Err(ErrorKind::Backend)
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
        if self.poisoned {
            return Err(ErrorKind::Poisoned);
        }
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
