//! ECDSA P-256 signing on STM32 PKA with hedged RFC 6979 nonces from HASH.

use krabi_crypto_hal::alg::EcdsaP256;
use krabi_crypto_hal::{ErrorKind, ErrorType, Sign, SignParams, SigningKey, Verify, VerifyError};
use zeroize::Zeroizing;

use crate::p256::scalar_in_range;
use crate::pka::SignOutcome;
use crate::rfc6979::NonceGenerator;
use crate::{Stm32Hash, Stm32Pka};

/// Candidate nonces tried before a signature is abandoned.
const NONCE_ATTEMPTS: usize = 16;

/// A RAM-backed P-256 signing key. Its scalar is zeroized on drop.
pub struct P256Key {
    scalar: Zeroizing<[u8; 32]>,
    public: [u8; 64],
}

/// Borrows [`Stm32Pka`] for ECDSA signing and [`Stm32Hash`] for hedged
/// RFC 6979 nonce derivation.
pub struct Stm32Signer<'a> {
    pka: &'a mut Stm32Pka,
    hash: &'a mut Stm32Hash,
}

impl<'a> Stm32Signer<'a> {
    /// Create a P-256 signer borrowing the PKA and HASH drivers.
    pub fn new(pka: &'a mut Stm32Pka, hash: &'a mut Stm32Hash) -> Self {
        Self { pka, hash }
    }

    /// Import a big-endian P-256 scalar, deriving its public point on the PKA.
    pub fn import_signing_key(
        &mut self,
        raw: &[u8; 32],
    ) -> Result<SigningKey<EcdsaP256, P256Key>, ErrorKind> {
        self.pka.check_ready()?;
        if !scalar_in_range(raw) {
            return Err(ErrorKind::InvalidInput);
        }
        let public = self.pka.p256_public(raw)?;
        Ok(SigningKey::new(P256Key {
            scalar: Zeroizing::new(*raw),
            public,
        }))
    }
}

impl ErrorType for Stm32Signer<'_> {
    type Error = ErrorKind;
}

impl SignParams<EcdsaP256> for Stm32Signer<'_> {
    type SigningKey = P256Key;
}

impl Sign<EcdsaP256> for Stm32Signer<'_> {
    fn public_key(
        &mut self,
        key: &SigningKey<EcdsaP256, P256Key>,
        out: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        self.pka.check_ready()?;
        *out = key.as_inner().public;
        Ok(())
    }

    fn sign(
        &mut self,
        key: &SigningKey<EcdsaP256, P256Key>,
        input: &[u8; 32],
        entropy: &[u8; 32],
        signature: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        signature.fill(0);
        self.pka.check_ready()?;
        let key = key.as_inner();
        let mut nonces = NonceGenerator::new(
            |k, parts, out| self.hash.hmac_sha256(k, parts, out),
            &key.scalar,
            input,
            entropy,
        )?;
        for _ in 0..NONCE_ATTEMPTS {
            let candidate =
                nonces.candidate(|k, parts, out| self.hash.hmac_sha256(k, parts, out))?;
            if scalar_in_range(&candidate) {
                let mut result = [0u8; 64];
                match self
                    .pka
                    .ecdsa_p256_sign(&key.scalar, input, &candidate, &mut result)?
                {
                    SignOutcome::Signed => {
                        match Verify::<EcdsaP256>::verify(self.pka, input, &key.public, &result) {
                            Ok(()) => {}
                            Err(VerifyError::Invalid) => return Err(ErrorKind::Backend),
                            Err(VerifyError::Machine(error)) => return Err(error),
                        }
                        *signature = result;
                        return Ok(());
                    }
                    // RFC 6979 §3.2(h.3): advance DRBG when r == 0 or s == 0.
                    SignOutcome::ZeroComponent => {}
                }
            }
            nonces.advance(|k, parts, out| self.hash.hmac_sha256(k, parts, out))?;
        }
        Err(ErrorKind::Backend)
    }
}
