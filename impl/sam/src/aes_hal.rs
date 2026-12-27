//! The AES peripheral behind `krabi-crypto-hal`'s AEAD and block-cipher traits.

use atsamd_hal::pac::Aes;
use krabi_crypto_hal::alg::{Aes128, Aes128Gcm};
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, AeadParams, BlockCipherEnc, BlockImportKey, BlockParams,
    ErrorKind, ErrorType, Key,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::aes_core::{ecb, gcm};

/// Imported AES-128-GCM key for [`Same5xAes`], zeroized on drop.
pub struct Same5xAesGcmKey(Zeroizing<[u8; 16]>);

impl ZeroizeOnDrop for Same5xAesGcmKey {}

/// Imported AES-128 block key for [`Same5xAes`], zeroized on drop.
pub struct Same5xAesKey(Zeroizing<[u8; 16]>);

impl ZeroizeOnDrop for Same5xAesKey {}

/// Hardware AES-128 / AES-128-GCM machine owning the SAM D5x/E5x `AES` peripheral.
///
/// The board must enable the `AES` APB clock before constructing this adapter.
pub struct Same5xAes {
    peripheral: Aes,
    countermeasure_seed: u32,
}

impl Same5xAes {
    /// Creates a new adapter owning `peripheral`.
    ///
    /// `countermeasure_seed` seeds the peripheral's DPA countermeasures; take
    /// it from the TRNG. Zero is replaced by a fixed non-zero value.
    pub fn new(peripheral: Aes, countermeasure_seed: u32) -> Self {
        Self {
            peripheral,
            countermeasure_seed: if countermeasure_seed == 0 {
                0x9e37_79b9
            } else {
                countermeasure_seed
            },
        }
    }

    /// Releases the underlying `AES` peripheral.
    pub fn free(self) -> Aes {
        self.peripheral
    }

    fn next_seed(&mut self) -> u32 {
        let seed = self.countermeasure_seed;
        let mut next = seed;
        next ^= next << 13;
        next ^= next >> 17;
        next ^= next << 5;
        self.countermeasure_seed = next;
        seed
    }
}

impl ErrorType for Same5xAes {
    type Error = ErrorKind;
}

impl AeadParams<Aes128Gcm> for Same5xAes {
    type Key = Same5xAesGcmKey;
}

impl AeadImportKey<Aes128Gcm> for Same5xAes {
    fn import_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128Gcm, Self::Key>, ErrorKind> {
        Ok(Key::new(Same5xAesGcmKey(Zeroizing::new(*raw))))
    }
}

impl Aead<Aes128Gcm> for Same5xAes {
    fn seal(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), ErrorKind> {
        tag.zeroize();
        let seed = self.next_seed();
        match gcm(
            &self.peripheral,
            seed,
            &key.as_inner().0,
            nonce,
            aad,
            buf,
            true,
        ) {
            Ok(computed) => {
                *tag = computed;
                Ok(())
            }
            Err(_) => {
                buf.zeroize();
                tag.zeroize();
                Err(ErrorKind::Backend)
            }
        }
    }

    fn open(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        let seed = self.next_seed();
        let Ok(computed) = gcm(
            &self.peripheral,
            seed,
            &key.as_inner().0,
            nonce,
            aad,
            buf,
            false,
        ) else {
            buf.zeroize();
            return Err(AeadError);
        };
        if bool::from(computed.ct_eq(tag)) {
            Ok(())
        } else {
            buf.zeroize();
            Err(AeadError)
        }
    }
}

impl BlockParams<Aes128> for Same5xAes {
    type Key = Same5xAesKey;
}

impl BlockImportKey<Aes128> for Same5xAes {
    fn import_block_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128, Self::Key>, ErrorKind> {
        Ok(Key::new(Same5xAesKey(Zeroizing::new(*raw))))
    }
}

impl BlockCipherEnc<Aes128> for Same5xAes {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, Self::Key>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), ErrorKind> {
        if blocks.is_empty() {
            return Ok(());
        }
        let seed = self.next_seed();
        ecb(&self.peripheral, seed, &key.as_inner().0, blocks).map_err(|_| {
            blocks.as_flattened_mut().zeroize();
            ErrorKind::Backend
        })
    }
}
