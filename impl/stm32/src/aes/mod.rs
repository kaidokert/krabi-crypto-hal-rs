//! AES-128-GCM (and AES-128 block encryption where backed by an ECB core) on
//! the STM32 CRYP / AES peripheral.

#[cfg(feature = "_aes-v3")]
mod aes_v3;
#[cfg(feature = "_aes-v3")]
use aes_v3 as hw;
#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
mod ecb_gcm;
#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
use ecb_gcm as hw;

use krabi_crypto_hal::alg::Aes128Gcm;
use krabi_crypto_hal::{Aead, AeadError, AeadImportKey, AeadParams, ErrorKind, ErrorType, Key};
#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
use krabi_crypto_hal::{BlockCipherEnc, BlockImportKey, BlockParams, alg::Aes128};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::chip::AesPeripheral;

/// Owns the STM32 AES / CRYP peripheral.
///
/// The board enables the peripheral clock before calling [`Stm32Aes::new`].
/// If the peripheral does not return to idle after a failed operation, the
/// driver latches a poisoned state and rejects every later operation
/// ([`ErrorKind::Poisoned`], or [`AeadError`] from [`Aead::open`]) until the
/// board resets the peripheral and constructs a fresh driver.
pub struct Stm32Aes {
    peripheral: AesPeripheral,
    poisoned: bool,
}

impl Stm32Aes {
    /// Take ownership of the clocked AES / CRYP peripheral.
    pub fn new(peripheral: AesPeripheral) -> Self {
        Self {
            peripheral,
            poisoned: false,
        }
    }

    /// Run `op` on a usable peripheral, poisoning the driver if `op` fails
    /// and the peripheral then cannot be stopped.
    fn guarded(
        &mut self,
        op: impl FnOnce(&AesPeripheral) -> Result<(), ErrorKind>,
    ) -> Result<(), ErrorKind> {
        if self.poisoned {
            return Err(ErrorKind::Poisoned);
        }
        let result = op(&self.peripheral);
        if result.is_err() && !hw::stop(&self.peripheral) {
            self.poisoned = true;
        }
        result
    }

    /// Release the underlying PAC peripheral token.
    pub fn free(self) -> AesPeripheral {
        self.peripheral
    }
}

impl ErrorType for Stm32Aes {
    type Error = ErrorKind;
}

impl AeadParams<Aes128Gcm> for Stm32Aes {
    type Key = Zeroizing<[u8; 16]>;
}

impl AeadImportKey<Aes128Gcm> for Stm32Aes {
    fn import_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128Gcm, Self::Key>, ErrorKind> {
        Ok(Key::new(Zeroizing::new(*raw)))
    }
}

impl Aead<Aes128Gcm> for Stm32Aes {
    fn seal(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), ErrorKind> {
        let key = key.as_inner();
        #[cfg(feature = "_aes-v3")]
        let result = self.guarded(|aes| hw::gcm(aes, key, nonce, aad, &mut *buf, true, &mut *tag));
        #[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
        let result = self.guarded(|aes| hw::gcm(aes, key, nonce, aad, &mut *buf, false, &mut *tag));

        if let Err(error) = result {
            buf.zeroize();
            tag.zeroize();
            return Err(error);
        }
        Ok(())
    }

    fn open(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        let mut computed = Zeroizing::new([0u8; 16]);
        let key = key.as_inner();
        #[cfg(feature = "_aes-v3")]
        let result =
            self.guarded(|aes| hw::gcm(aes, key, nonce, aad, &mut *buf, false, &mut computed));
        #[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
        let result =
            self.guarded(|aes| hw::gcm(aes, key, nonce, aad, &mut *buf, true, &mut computed));

        match result {
            Ok(()) if bool::from(computed.ct_eq(tag)) => Ok(()),
            _ => {
                buf.zeroize();
                Err(AeadError)
            }
        }
    }
}

#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
impl BlockParams<Aes128> for Stm32Aes {
    type Key = Zeroizing<[u8; 16]>;
}

#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
impl BlockImportKey<Aes128> for Stm32Aes {
    fn import_block_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128, Self::Key>, ErrorKind> {
        Ok(Key::new(Zeroizing::new(*raw)))
    }
}

#[cfg(any(feature = "_cryp", feature = "_aes-v2"))]
impl BlockCipherEnc<Aes128> for Stm32Aes {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, Self::Key>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), ErrorKind> {
        let key = key.as_inner();
        if let Err(error) = self.guarded(|aes| hw::encrypt_blocks(aes, key, &mut *blocks)) {
            blocks.as_flattened_mut().zeroize();
            return Err(error);
        }
        Ok(())
    }
}
