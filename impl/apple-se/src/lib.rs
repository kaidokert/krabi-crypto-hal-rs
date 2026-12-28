//! Apple Secure Enclave (`Security.framework`) adapter for `krabi-crypto-hal`.
//!
//! P-256 signing and key exchange where private keys are created inside the
//! enclave and never leave it; the process holds only a `SecKey` handle.

#![deny(unsafe_code)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

#[allow(unsafe_code)]
mod ffi;

use ffi::{CfData, CfDict, CfNumber, Const, OsError, SecKey};
use krabi_crypto_hal::alg::{EcdsaP256, P256};
use krabi_crypto_hal::{
    Error, ErrorKind, ErrorType, KeyExchange, KxParams, Secret, Sign, SignParams, SigningKey,
};

/// A P-256 signing key held by the enclave. Not `Clone`: the handle is the
/// key.
pub struct EnclaveSigningKey(SecKey);

/// A P-256 key-exchange secret held by the enclave. A separate type from
/// [`EnclaveSigningKey`] so an unwrapped signing key cannot be rewrapped as a
/// [`Secret`] and used for ECDH, or the reverse.
///
/// ```compile_fail
/// use krabi_crypto_hal::{Secret, alg::P256};
/// use krabi_crypto_hal_apple_se::{EnclaveSecret, SecureEnclave};
///
/// let key = SecureEnclave::new().generate_signing_key().unwrap();
/// let _: Secret<P256, EnclaveSecret> = Secret::new(key.into_inner());
/// ```
pub struct EnclaveSecret(SecKey);

/// A failed enclave operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnclaveError {
    /// `Security.framework` failed with this `OSStatus`.
    Status(isize),
    /// A failure that came with no `OSStatus`.
    Other(ErrorKind),
}

impl From<ErrorKind> for EnclaveError {
    fn from(kind: ErrorKind) -> Self {
        Self::Other(kind)
    }
}

impl From<OsError> for EnclaveError {
    fn from(error: OsError) -> Self {
        error
            .0
            .map_or(Self::Other(ErrorKind::Backend), Self::Status)
    }
}

impl Error for EnclaveError {
    fn kind(&self) -> ErrorKind {
        match *self {
            // errSecMissingEntitlement, errSecAuthFailed, errSecUserCanceled,
            // errSecInteractionNotAllowed
            Self::Status(-34018 | -25293 | -128 | -25308) => ErrorKind::Denied,
            Self::Status(-4) => ErrorKind::Unsupported,
            // errSecParam, errSecDecode
            Self::Status(-50 | -26275) => ErrorKind::InvalidInput,
            Self::Status(_) => ErrorKind::Backend,
            Self::Other(kind) => kind,
        }
    }
}

/// Apple Secure Enclave machine for P-256 signing and ECDH key exchange.
pub struct SecureEnclave {
    _private: (),
}

impl SecureEnclave {
    /// Create a Secure Enclave handle. Enclave availability is discovered when
    /// a key is created.
    pub fn new() -> Self {
        Self { _private: () }
    }

    /// Generate an ephemeral non-permanent P-256 signing key inside the
    /// enclave.
    pub fn generate_signing_key(
        &mut self,
    ) -> Result<SigningKey<EcdsaP256, EnclaveSigningKey>, EnclaveError> {
        self.create_key()
            .map(|key| SigningKey::new(EnclaveSigningKey(key)))
    }

    fn create_key(&mut self) -> Result<SecKey, EnclaveError> {
        let bits = CfNumber::from_i32(256).ok_or(ErrorKind::Backend)?;
        let mut private = CfDict::new().ok_or(ErrorKind::Backend)?;
        private.set(Const::IsPermanent, &Const::False);
        let mut params = CfDict::new().ok_or(ErrorKind::Backend)?;
        params.set(Const::KeyType, &Const::KeyTypeEcPrimeRandom);
        params.set(Const::KeySizeInBits, &bits);
        params.set(Const::TokenId, &Const::TokenIdSecureEnclave);
        params.set(Const::PrivateKeyAttrs, &private);
        SecKey::create_random(&params).map_err(EnclaveError::from)
    }

    fn export_public(&mut self, key: &SecKey, out: &mut [u8; 64]) -> Result<(), EnclaveError> {
        out.fill(0);
        let public = key.public_key().ok_or(ErrorKind::Backend)?;
        let data = public.external_representation()?;
        // X9.63: 0x04 || X || Y; strip the uncompressed tag byte.
        let [0x04, raw @ ..] = data.as_bytes() else {
            return Err(ErrorKind::Backend.into());
        };
        *out = raw.try_into().map_err(|_| ErrorKind::Backend)?;
        Ok(())
    }
}

#[cfg(test)]
impl SecureEnclave {
    /// Whether the OS will hand over the private scalar. Expected: no.
    pub(crate) fn private_key_exports(
        &mut self,
        key: &EnclaveSigningKey,
    ) -> Result<usize, EnclaveError> {
        let data = key.0.external_representation()?;
        Ok(data.as_bytes().len())
    }
}

impl Default for SecureEnclave {
    fn default() -> Self {
        Self::new()
    }
}

/// `SEQUENCE { INTEGER r, INTEGER s }` to fixed-width `r || s`.
pub(crate) fn der_to_raw(der: &[u8], out: &mut [u8; 64]) -> Option<()> {
    fn integer<'a>(der: &'a [u8], at: &mut usize) -> Option<&'a [u8]> {
        if *der.get(*at)? != 0x02 {
            return None;
        }
        let len = *der.get(*at + 1)? as usize;
        let body = der.get(*at + 2..*at + 2 + len)?;
        *at += 2 + len;
        // DER: non-empty, non-negative, and minimal — a leading zero only
        // when the next octet has its top bit set.
        let body = match body {
            [] => return None,
            [0] => return None,
            [0, next, ..] if next & 0x80 == 0 => return None,
            [0, rest @ ..] => rest,
            [first, ..] if first & 0x80 != 0 => return None,
            _ => body,
        };
        (body.len() <= 32).then_some(body)
    }
    if *der.first()? != 0x30 || *der.get(1)? as usize != der.len() - 2 {
        return None;
    }
    let mut at = 2;
    let r = integer(der, &mut at)?;
    let s = integer(der, &mut at)?;
    if at != der.len() {
        return None;
    }
    out.fill(0);
    out[32 - r.len()..32].copy_from_slice(r);
    out[64 - s.len()..].copy_from_slice(s);
    Some(())
}

impl ErrorType for SecureEnclave {
    type Error = EnclaveError;
}

impl SignParams<EcdsaP256> for SecureEnclave {
    type SigningKey = EnclaveSigningKey;
}

impl Sign<EcdsaP256> for SecureEnclave {
    fn public_key(
        &mut self,
        key: &SigningKey<EcdsaP256, EnclaveSigningKey>,
        out: &mut [u8; 64],
    ) -> Result<(), EnclaveError> {
        self.export_public(&key.as_inner().0, out)
    }

    fn sign(
        &mut self,
        key: &SigningKey<EcdsaP256, EnclaveSigningKey>,
        hash: &[u8; 32],
        // The enclave draws its own nonce and takes no caller entropy.
        _entropy: &[u8; 32],
        signature: &mut [u8; 64],
    ) -> Result<(), EnclaveError> {
        signature.fill(0);
        let digest = CfData::from_bytes(hash).ok_or(ErrorKind::Backend)?;
        let der = key.as_inner().0.sign_sha256_digest(&digest)?;
        der_to_raw(der.as_bytes(), signature).ok_or(ErrorKind::Backend.into())
    }
}

impl KxParams<P256> for SecureEnclave {
    type Secret = EnclaveSecret;
}

impl KeyExchange<P256> for SecureEnclave {
    fn generate(
        &mut self,
        // Ignored: the scalar is generated inside the enclave.
        _entropy: &[u8; 32],
        public: &mut [u8; 64],
    ) -> Result<Secret<P256, EnclaveSecret>, EnclaveError> {
        public.fill(0);
        let key = self.create_key()?;
        self.export_public(&key, public)?;
        Ok(Secret::new(EnclaveSecret(key)))
    }

    fn agree(
        &mut self,
        secret: Secret<P256, EnclaveSecret>,
        peer: &[u8; 64],
        shared: &mut [u8; 32],
    ) -> Result<(), EnclaveError> {
        shared.fill(0);
        let secret = secret.into_inner();
        let mut x963 = [0x04u8; 65];
        x963[1..].copy_from_slice(peer);

        let mut attrs = CfDict::new().ok_or(ErrorKind::Backend)?;
        attrs.set(Const::KeyType, &Const::KeyTypeEcPrimeRandom);
        attrs.set(Const::KeyClass, &Const::KeyClassPublic);
        let peer_data = CfData::from_bytes(&x963).ok_or(ErrorKind::Backend)?;
        // Security.framework validates the point here, so an off-curve peer
        // is refused before the enclave is involved.
        let peer_key = SecKey::from_data(&peer_data, &attrs)?;

        let empty = CfDict::new().ok_or(ErrorKind::Backend)?;
        let out = secret.0.key_exchange(&peer_key, &empty)?;
        *shared = out.as_bytes().try_into().map_err(|_| ErrorKind::Backend)?;
        // Accumulate over every octet: the shared secret is secret, so the
        // check must not stop at its first non-zero octet.
        if shared
            .iter()
            .fold(0u8, |acc, &b| core::hint::black_box(acc | b))
            == 0
        {
            return Err(ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
