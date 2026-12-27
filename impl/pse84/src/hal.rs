use super::*;
use krabi_crypto_hal::alg::Aes128Gcm;
use krabi_crypto_hal::{Aead, AeadError, AeadImportKey, AeadParams, ErrorKind, ErrorType, Key};
use krabi_crypto_hal::{BlockCipherEnc, BlockImportKey, BlockParams, alg::Aes128};

impl ErrorType for Pse84Machine<'_> {
    type Error = Pse84CryptoError;
}

impl krabi_crypto_hal::Error for Pse84CryptoError {
    fn kind(&self) -> ErrorKind {
        match self {
            Self::Busy => ErrorKind::Busy,
            Self::NotClaimed => ErrorKind::NotReady,
            Self::InvalidLength => ErrorKind::Length,
            _ => ErrorKind::Backend,
        }
    }
}

impl AeadParams<Aes128Gcm> for Pse84Machine<'_> {
    type Key = Aes128GcmKey;
}

impl AeadImportKey<Aes128Gcm> for Pse84Machine<'_> {
    fn import_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128Gcm, Self::Key>, Self::Error> {
        diagnosed(|| Ok(Key::new(Aes128GcmKey(Zeroizing::new(*raw)))))
    }
}

impl Aead<Aes128Gcm> for Pse84Machine<'_> {
    fn seal(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), Self::Error> {
        diagnosed(|| {
            let raw = &key.as_inner().0;
            tag.zeroize();
            with_engine(|hw| gcm_encrypt(hw, raw, nonce, aad, buf))
                .map(|t| *tag = t)
                .inspect_err(|_| {
                    buf.zeroize();
                    tag.zeroize();
                })
        })
    }

    fn open(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        diagnosed(|| {
            let raw = &key.as_inner().0;
            with_engine(|hw| gcm_decrypt(hw, raw, nonce, aad, buf, tag))
                .inspect_err(|_| buf.zeroize())
        })
        .map_err(|_| AeadError)
    }
}

impl BlockParams<Aes128> for Pse84Machine<'_> {
    type Key = Zeroizing<[u8; 16]>;
}

impl BlockImportKey<Aes128> for Pse84Machine<'_> {
    fn import_block_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128, Self::Key>, Self::Error> {
        diagnosed(|| Ok(Key::new(Zeroizing::new(*raw))))
    }
}

impl BlockCipherEnc<Aes128> for Pse84Machine<'_> {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, Self::Key>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), Self::Error> {
        if blocks.is_empty() {
            return Ok(());
        }
        diagnosed(|| {
            with_engine(|hw| {
                for block in blocks.iter_mut() {
                    *block = hw.encrypt_block(key.as_inner(), block)?;
                }
                Ok(())
            })
            .inspect_err(|_| blocks.as_flattened_mut().zeroize())
        })
    }
}
