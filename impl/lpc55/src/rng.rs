//! Hardware TRNG adapter for the NXP LPC55S6x `RNG` peripheral.

use krabi_crypto_hal::ErrorKind;
use lpc55_pac::RNG;
use rand_core::{TryCryptoRng, TryRng};
use zeroize::{Zeroize, Zeroizing};

const SPIN_LIMIT: usize = 200_000;

/// Hardware true-random generator owning the LPC55S6x `RNG` peripheral.
///
/// The caller must enable the `RNG` peripheral clock (`SYSCON.AHBCLKCTRL2`)
/// and power on the analog RNG (`PMC.PDRUNCFG0`) before constructing this
/// adapter.
///
/// Applies a continuous repetition check across consecutive 32-bit outputs;
/// if the peripheral stalls or repeats two consecutive words, the adapter
/// enters a poisoned state and rejects subsequent calls with
/// [`ErrorKind::Poisoned`].
pub struct Lpc55Rng {
    peripheral: RNG,
    last_word: Option<u32>,
    poisoned: bool,
}

impl Lpc55Rng {
    /// Create a TRNG adapter owning the enabled `RNG` peripheral.
    pub fn new(peripheral: RNG) -> Self {
        Self {
            peripheral,
            last_word: None,
            poisoned: false,
        }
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

    fn next_checked_word(&mut self) -> Result<u32, ErrorKind> {
        if self.poisoned {
            return Err(ErrorKind::Poisoned);
        }

        // Wait for at least one full 32-bit entropy refresh cycle.
        let mut refreshed = false;
        for _ in 0..SPIN_LIMIT {
            if self.peripheral.counter_val.read().refresh_cnt().bits() != 0 {
                refreshed = true;
                break;
            }
        }
        if !refreshed {
            self.poisoned = true;
            return Err(ErrorKind::Backend);
        }

        let word = self.peripheral.random_number.read().bits();
        if self.last_word == Some(word) {
            self.poisoned = true;
            return Err(ErrorKind::Backend);
        }
        self.last_word = Some(word);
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
