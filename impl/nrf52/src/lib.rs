//! nRF52 AES-128 ECB hardware adapter.
//!
//! Select exactly one target feature (`nrf52832`, `nrf52833`, or `nrf52840`).
//! CCM and AAR share the underlying AES core and take priority over ECB; any
//! block they interrupt is reported as [`ErrorKind::Backend`].
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

#[cfg(all(
    not(test),
    not(any(feature = "nrf52832", feature = "nrf52833", feature = "nrf52840"))
))]
compile_error!("enable exactly one chip feature: `nrf52832`, `nrf52833`, or `nrf52840`");

#[cfg(any(
    all(feature = "nrf52832", feature = "nrf52833"),
    all(feature = "nrf52832", feature = "nrf52840"),
    all(feature = "nrf52833", feature = "nrf52840"),
))]
compile_error!("enable only one chip feature: `nrf52832`, `nrf52833`, or `nrf52840`");

#[cfg(all(not(test), feature = "nrf52832"))]
use nrf52832_pac as pac;
#[cfg(all(not(test), feature = "nrf52833"))]
use nrf52833_pac as pac;
#[cfg(all(not(test), feature = "nrf52840"))]
use nrf52840_pac as pac;

#[cfg(not(test))]
mod engine;
#[cfg(not(test))]
use engine::Engine;
#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::Engine;

use krabi_crypto_hal::alg::Aes128;
use krabi_crypto_hal::{BlockCipherEnc, BlockImportKey, BlockParams, ErrorKind, ErrorType, Key};
use zeroize::{Zeroize, Zeroizing};

pub(crate) enum EcbError {
    /// CCM or AAR took the shared AES core first.
    Aborted,
    /// The engine neither finished nor acknowledged a stop, so EasyDMA may
    /// still access its buffer.
    Stalled,
}

/// Hardware AES-128 encryption-only block cipher owning the nRF52 `ECB` peripheral.
///
/// If an operation stalls without acknowledging `TASKS_STOPECB`, the adapter
/// enters a poisoned state and rejects all subsequent calls with
/// [`ErrorKind::Poisoned`].
pub struct NrfEcb {
    hw: Engine,
    poisoned: bool,
}

impl NrfEcb {
    /// Creates a new adapter taking ownership of the nRF52 `ECB` peripheral.
    #[cfg(not(test))]
    pub fn new(peripheral: pac::ECB) -> Self {
        Self::from_engine(Engine::new(peripheral))
    }

    fn from_engine(hw: Engine) -> Self {
        Self {
            hw,
            poisoned: false,
        }
    }

    /// Releases the `ECB` peripheral, or returns `Err(self)` if the engine is poisoned.
    #[cfg(not(test))]
    pub fn free(self) -> Result<pac::ECB, Self> {
        if self.poisoned {
            return Err(self);
        }
        Ok(self.hw.into_inner())
    }
}

impl ErrorType for NrfEcb {
    type Error = ErrorKind;
}

impl BlockParams<Aes128> for NrfEcb {
    type Key = Zeroizing<[u8; 16]>;
}

impl BlockImportKey<Aes128> for NrfEcb {
    fn import_block_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128, Self::Key>, ErrorKind> {
        if self.poisoned {
            return Err(ErrorKind::Poisoned);
        }
        Ok(Key::new(Zeroizing::new(*raw)))
    }
}

impl BlockCipherEnc<Aes128> for NrfEcb {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, Self::Key>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), ErrorKind> {
        if blocks.is_empty() {
            return Ok(());
        }
        if self.poisoned {
            blocks.as_flattened_mut().zeroize();
            return Err(ErrorKind::Poisoned);
        }
        for block in blocks.iter_mut() {
            match self.hw.encrypt_block(key.as_inner(), block) {
                Ok(cipher_text) => *block = *cipher_text,
                Err(error) => {
                    blocks.as_flattened_mut().zeroize();
                    return Err(match error {
                        EcbError::Aborted => ErrorKind::Backend,
                        EcbError::Stalled => {
                            self.poisoned = true;
                            ErrorKind::Poisoned
                        }
                    });
                }
            }
        }
        Ok(())
    }
}
