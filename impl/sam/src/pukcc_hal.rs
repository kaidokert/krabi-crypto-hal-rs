//! PUKCC behind `krabi-crypto-hal`'s modular-exponentiation, verification,
//! and key-exchange traits.

use atsamd_hal::pac::Mclk;
use atsamd_hal::pukcc::Pukcc;
use krabi_crypto_hal::alg::{EcdsaP256, P256, PublicExp};
use krabi_crypto_hal::{
    ErrorKind, ErrorType, KeyExchange, KxParams, ModExp, Secret, Verify, VerifyError,
};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::pukcc;

/// Narrowest modulus, in octets, sent to the ROM. Below 24 octets its ExpMod
/// was measured not returning, or taking tens of seconds; narrower operands
/// are left to the caller's software fallback.
const MIN_MODULUS: usize = 32;
/// Widest modulus, in octets, the Crypto RAM layout of `ModExp` holds: 4096
/// bits.
const MAX_MODULUS: usize = 512;
/// Longest exponent, in octets, that fits beside it.
const MAX_EXPONENT: usize = 252;

const P256_BASE: [u8; 65] = hex_literal::hex!(
    "04\
     6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296\
     4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
);

/// Hardware PUKCC adapter for modular exponentiation, ECDSA P-256 verification,
/// and P-256 key exchange.
///
/// The PAC exposes no peripheral token for PUKCC, so construct at most one
/// instance per device.
pub struct Same5xPukcc {
    pub(crate) hw: Pukcc,
}

impl Same5xPukcc {
    /// Enables the PUKCC clock and runs the ROM self-test.
    pub fn new(mclk: &mut Mclk) -> Result<Self, ErrorKind> {
        let hw = Pukcc::enable(mclk).map_err(|_| ErrorKind::Backend)?;
        Ok(Self { hw })
    }

    /// Derive the public point `x || y` of a P-256 scalar. A scalar outside
    /// `[1, n-1]` is [`ErrorKind::InvalidInput`]; `public` is zeroed on failure.
    pub(crate) fn p256_public_key(
        &mut self,
        scalar: &[u8; 32],
        public: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        public.fill(0);
        if !pukcc::p256::p256_scalar_valid(scalar) {
            return Err(ErrorKind::InvalidInput);
        }
        let mut point = [0; 65];
        pukcc::p256_scalar_mult_trusted(&self.hw, scalar, &P256_BASE, &mut point)
            .map_err(|_| ErrorKind::Backend)?;
        public.copy_from_slice(&point[1..]);
        Ok(())
    }
}

impl ErrorType for Same5xPukcc {
    type Error = ErrorKind;
}

impl ModExp<PublicExp> for Same5xPukcc {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), ErrorKind> {
        let width = modulus.len();
        if !(MIN_MODULUS..=MAX_MODULUS).contains(&width)
            || out.len() != width
            || base.is_empty()
            || base.len() > width
            || exponent.is_empty()
            || exponent.len() > width
            || exponent.len() > MAX_EXPONENT
        {
            return Err(ErrorKind::Length);
        }
        if modulus[0] == 0 || modulus[width - 1] & 1 == 0 || !below(base, modulus) {
            return Err(ErrorKind::InvalidInput);
        }
        if exponent.iter().all(|&byte| byte == 0) {
            out.fill(0);
            out[width - 1] = 1;
            return Ok(());
        }
        if let Err(error) = pukcc::modular_exponentiate(&self.hw, base, exponent, modulus, out) {
            out.fill(0);
            return Err(match error {
                pukcc::Error::Hardware(_) | pukcc::Error::SelfTest => ErrorKind::Backend,
                _ => ErrorKind::Length,
            });
        }
        if !below(out, modulus) {
            out.fill(0);
            return Err(ErrorKind::Backend);
        }
        Ok(())
    }
}

/// `value < modulus`, reading a shorter `value` as left-padded with zeros.
fn below(value: &[u8], modulus: &[u8]) -> bool {
    let pad = modulus.len() - value.len();
    if modulus[..pad].iter().any(|&byte| byte != 0) {
        return true;
    }
    value.iter().cmp(modulus[pad..].iter()).is_lt()
}

impl Verify<EcdsaP256> for Same5xPukcc {
    fn verify(
        &mut self,
        input: &[u8; 32],
        public_key: &[u8; 64],
        signature: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        if !pukcc::p256::p256_point_valid(&self.hw, public_key).map_err(|_| ErrorKind::Backend)? {
            return Err(VerifyError::Invalid);
        }
        if pukcc::ecdsa_p256_verify(&self.hw, public_key, input, signature)
            .map_err(|_| ErrorKind::Backend)?
        {
            Ok(())
        } else {
            Err(VerifyError::Invalid)
        }
    }
}

/// One-use, zeroizing P-256 scalar.
pub struct P256Scalar(pub(crate) Zeroizing<[u8; 32]>);

impl ZeroizeOnDrop for P256Scalar {}

impl KxParams<P256> for Same5xPukcc {
    type Secret = P256Scalar;
}

impl KeyExchange<P256> for Same5xPukcc {
    /// `entropy` is the scalar; one outside `[1, n-1]` is
    /// [`ErrorKind::InvalidInput`], for the caller to retry.
    fn generate(
        &mut self,
        entropy: &[u8; 32],
        public: &mut [u8; 64],
    ) -> Result<Secret<P256, Self::Secret>, ErrorKind> {
        self.p256_public_key(entropy, public)?;
        Ok(Secret::new(P256Scalar(Zeroizing::new(*entropy))))
    }

    fn agree(
        &mut self,
        secret: Secret<P256, Self::Secret>,
        peer: &[u8; 64],
        shared: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        shared.fill(0);
        let mut sec1 = [4; 65];
        sec1[1..].copy_from_slice(peer);
        let mut point = Zeroizing::new([0; 65]);
        // The multiplication checks the peer's coordinates and curve
        // membership before it uses the scalar.
        pukcc::p256_scalar_mult(&self.hw, &secret.as_inner().0, &sec1, &mut point).map_err(
            |error| match error {
                pukcc::Error::InvalidOperand => ErrorKind::InvalidInput,
                _ => ErrorKind::Backend,
            },
        )?;
        if bool::from(point[1..33].ct_eq(&[0; 32])) {
            return Err(ErrorKind::InvalidInput);
        }
        shared.copy_from_slice(&point[1..33]);
        Ok(())
    }
}
