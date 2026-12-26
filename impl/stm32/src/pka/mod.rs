//! STM32 PKA (Public Key Accelerator) HAL adapter:
//! - [`Verify<EcdsaP256>`]
//! - [`KeyExchange<P256>`]
//! - [`KeyExchange<X25519>`]
//! - [`ModExp<PublicExp>`]

#[cfg(feature = "_pka-v1")]
mod v1;
#[cfg(feature = "_pka-v2")]
mod v2;

#[cfg(feature = "_pka-v1")]
use v1 as hw;
#[cfg(feature = "_pka-v2")]
use v2 as hw;

use krabi_crypto_hal::alg::{EcdsaP256, P256, PublicExp, X25519};
use krabi_crypto_hal::{
    ErrorKind, ErrorType, KeyExchange, KxParams, ModExp, Secret, Verify, VerifyError,
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::chip::pac;
use crate::p256::scalar_in_range;
use crate::x25519;

/// What the PKA's ECDSA signing command reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SignOutcome {
    Signed,
    /// `r` or `s` came out zero (RFC 6979 §3.2(h.3): advance and retry).
    ZeroComponent,
}

/// Owns the STM32 PKA peripheral.
///
/// The board enables the PKA clock before calling [`Stm32Pka::new`]. On a
/// command fault or timeout, the driver latches a poisoned state, attempts to
/// abort the command and zero PKA RAM, and stays poisoned until the board
/// resets the peripheral through RCC and constructs a fresh driver.
pub struct Stm32Pka {
    peripheral: pac::PKA,
    poisoned: bool,
}

impl Stm32Pka {
    /// Take ownership of the clocked PKA peripheral.
    pub fn new(peripheral: pac::PKA) -> Self {
        Self {
            peripheral,
            poisoned: false,
        }
    }

    /// Release the underlying PAC peripheral token.
    ///
    /// Every driver call that completes leaves PKA RAM zeroed. After a
    /// poisoning fault the abort may not have reached idle, so RAM may still
    /// hold operands; reset the PKA through RCC before reusing the token.
    pub fn free(self) -> pac::PKA {
        self.peripheral
    }

    pub(crate) fn check_ready(&self) -> Result<(), ErrorKind> {
        if self.poisoned {
            Err(ErrorKind::Poisoned)
        } else {
            Ok(())
        }
    }

    /// Run `op` on a ready PKA, wiping PKA RAM if it poisons the driver.
    ///
    /// The per-command clears skip a poisoned PKA because the sequencer may
    /// still be running; the wipe aborts it first.
    fn guarded<T>(
        &mut self,
        op: impl FnOnce(&pac::PKA, &mut bool) -> Result<T, ErrorKind>,
    ) -> Result<T, ErrorKind> {
        self.check_ready()?;
        let result = op(&self.peripheral, &mut self.poisoned);
        if self.poisoned {
            hw::wipe(&self.peripheral);
        }
        result
    }

    pub(crate) fn p256_public(&mut self, scalar: &[u8; 32]) -> Result<[u8; 64], ErrorKind> {
        self.guarded(|pka, poisoned| hw::p256_public(pka, poisoned, scalar))
    }

    pub(crate) fn ecdsa_p256_sign(
        &mut self,
        d: &[u8; 32],
        hash: &[u8; 32],
        nonce: &[u8; 32],
        signature: &mut [u8; 64],
    ) -> Result<SignOutcome, ErrorKind> {
        self.guarded(|pka, poisoned| hw::ecdsa_p256_sign(pka, poisoned, d, hash, nonce, signature))
    }
}

impl ErrorType for Stm32Pka {
    type Error = ErrorKind;
}

impl Verify<EcdsaP256> for Stm32Pka {
    fn verify(
        &mut self,
        input: &[u8; 32],
        public_key: &[u8; 64],
        signature: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        self.check_ready()?;
        let [r, s] = signature.as_chunks::<32>().0 else {
            return Err(VerifyError::Invalid);
        };
        if !scalar_in_range(r) || !scalar_in_range(s) {
            return Err(VerifyError::Invalid);
        }
        if self.guarded(|pka, poisoned| {
            hw::ecdsa_p256_verify(pka, poisoned, public_key, signature, input)
        })? {
            Ok(())
        } else {
            Err(VerifyError::Invalid)
        }
    }
}

impl ModExp<PublicExp> for Stm32Pka {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), ErrorKind> {
        self.check_ready()?;
        let width = modulus.len();
        if !(32..=hw::MAX_MODEXP_BYTES).contains(&width)
            || out.len() != width
            || base.is_empty()
            || base.len() > width
            || exponent.is_empty()
            || exponent.len() > width
        {
            return Err(ErrorKind::Length);
        }
        if modulus[0] == 0
            || modulus[width - 1] & 1 == 0
            || (base.len() == width && base >= modulus)
        {
            return Err(ErrorKind::InvalidInput);
        }
        if exponent.iter().all(|&byte| byte == 0) {
            out.fill(0);
            out[width - 1] = 1;
            return Ok(());
        }
        self.guarded(|pka, poisoned| hw::modexp(pka, poisoned, base, exponent, modulus, out))?;
        if &*out >= modulus {
            out.fill(0);
            return Err(ErrorKind::Backend);
        }
        Ok(())
    }
}

/// One-use, zeroizing P-256 ephemeral scalar held by the HAL.
pub struct P256Scalar(Zeroizing<[u8; 32]>);

impl KxParams<P256> for Stm32Pka {
    type Secret = P256Scalar;
}

impl KeyExchange<P256> for Stm32Pka {
    fn generate(
        &mut self,
        entropy: &[u8; 32],
        public: &mut [u8; 64],
    ) -> Result<Secret<P256, Self::Secret>, ErrorKind> {
        public.fill(0);
        self.check_ready()?;
        if !scalar_in_range(entropy) {
            return Err(ErrorKind::InvalidInput);
        }
        *public = self.p256_public(entropy)?;
        Ok(Secret::new(P256Scalar(Zeroizing::new(*entropy))))
    }

    fn agree(
        &mut self,
        secret: Secret<P256, Self::Secret>,
        peer: &[u8; 64],
        shared: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        shared.fill(0);
        let mut point = Zeroizing::new([0u8; 64]);
        self.guarded(|pka, poisoned| {
            if !hw::p256_valid_point(pka, poisoned, peer)? {
                return Err(ErrorKind::InvalidInput);
            }
            hw::p256_scalar_mul(pka, poisoned, &secret.as_inner().0, peer, &mut point)?;
            if !hw::p256_valid_point(pka, poisoned, &point)? {
                return Err(ErrorKind::Backend);
            }
            Ok(())
        })?;
        if bool::from(point[..32].ct_eq(&[0; 32])) {
            return Err(ErrorKind::InvalidInput);
        }
        shared.copy_from_slice(&point[..32]);
        Ok(())
    }
}

/// One-use, zeroizing X25519 ephemeral scalar held by the HAL.
pub struct X25519Scalar(Zeroizing<[u8; 32]>);

impl KxParams<X25519> for Stm32Pka {
    type Secret = X25519Scalar;
}

impl KeyExchange<X25519> for Stm32Pka {
    fn generate(
        &mut self,
        entropy: &[u8; 32],
        public: &mut [u8; 32],
    ) -> Result<Secret<X25519, Self::Secret>, ErrorKind> {
        public.fill(0);
        let scalar = Zeroizing::new(*entropy);
        let mut base = [0u8; 32];
        base[0] = 9;
        self.guarded(|pka, poisoned| {
            x25519::ladder(&mut hw::Field::new(pka, poisoned), &scalar, &base, public)
        })?;
        Ok(Secret::new(X25519Scalar(scalar)))
    }

    fn agree(
        &mut self,
        secret: Secret<X25519, Self::Secret>,
        peer: &[u8; 32],
        shared: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        shared.fill(0);
        self.guarded(|pka, poisoned| {
            x25519::ladder(
                &mut hw::Field::new(pka, poisoned),
                &secret.as_inner().0,
                peer,
                shared,
            )
        })
    }
}
