//! Hardware RNG (`pac::RNG`) implementing [`rand_core::TryRng`] and
//! [`rand_core::TryCryptoRng`].

use krabi_crypto_hal::ErrorKind;
use rand_core::{TryCryptoRng, TryRng};
use zeroize::Zeroize;

use crate::chip::pac;

const POLLS: usize = 1_000_000;

/// Owns the STM32 RNG peripheral.
///
/// The board enables the RNG clock and valid kernel clock before calling
/// [`Stm32Rng::new`]. On any seed or clock error the driver latches a poisoned
/// state until the board resets the peripheral and constructs a fresh driver.
pub struct Stm32Rng {
    peripheral: pac::RNG,
    failed: bool,
}

impl Stm32Rng {
    /// Take ownership of the clocked, reset RNG peripheral and enable it.
    pub fn new(peripheral: pac::RNG) -> Self {
        peripheral.cr().modify(|_, w| w.rngen().set_bit());
        Self {
            peripheral,
            failed: false,
        }
    }

    /// Release the underlying PAC peripheral token.
    pub fn free(self) -> pac::RNG {
        self.peripheral
    }
}

impl TryCryptoRng for Stm32Rng {}

impl TryRng for Stm32Rng {
    type Error = ErrorKind;

    fn try_next_u32(&mut self) -> Result<u32, ErrorKind> {
        if self.failed {
            return Err(ErrorKind::Poisoned);
        }
        for _ in 0..POLLS {
            let sr = self.peripheral.sr().read();
            // Reject both current and latched seed/clock errors, even with DRDY.
            if sr.cecs().bit_is_set()
                || sr.secs().bit_is_set()
                || sr.ceis().bit_is_set()
                || sr.seis().bit_is_set()
            {
                break;
            }
            if sr.drdy().bit_is_set() {
                return Ok(self.peripheral.dr().read().bits());
            }
        }
        self.failed = true;
        Err(ErrorKind::Backend)
    }

    fn try_next_u64(&mut self) -> Result<u64, ErrorKind> {
        let lo = u64::from(self.try_next_u32()?);
        Ok(lo | (u64::from(self.try_next_u32()?) << 32))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), ErrorKind> {
        for chunk in out.chunks_mut(4) {
            match self.try_next_u32() {
                Ok(word) => chunk.copy_from_slice(&word.to_le_bytes()[..chunk.len()]),
                Err(err) => {
                    out.zeroize();
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}
