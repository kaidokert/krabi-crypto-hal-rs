//! Hedged RFC 6979 P-256 signing on PUKCC, with the nonce derived through ICM
//! HMAC-SHA256.

use krabi_crypto_hal::alg::EcdsaP256;
use krabi_crypto_hal::{ErrorKind, ErrorType, Sign, SignParams, SigningKey};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{Same5xIcm, Same5xPukcc, pukcc};

/// Candidate nonces tried before a signature is abandoned. A correct ICM and
/// PUKCC need more than one with probability around 2^-32; the bound stops a
/// faulty block from looping forever.
const NONCE_ATTEMPTS: usize = 16;

/// A RAM-backed P-256 signing key. Its scalar is wiped on drop.
pub struct Same5xP256Key {
    scalar: Zeroizing<[u8; 32]>,
    public: [u8; 64],
}

impl ZeroizeOnDrop for Same5xP256Key {}

/// Borrows the PUKCC for signing and the ICM for nonce derivation.
pub struct Same5xSigner<'a> {
    pukcc: &'a mut Same5xPukcc,
    icm: &'a mut Same5xIcm,
}

impl<'a> Same5xSigner<'a> {
    /// Create a signer backed by the given PUKCC and ICM peripherals.
    pub fn new(pukcc: &'a mut Same5xPukcc, icm: &'a mut Same5xIcm) -> Self {
        Self { pukcc, icm }
    }

    /// Import a big-endian scalar, deriving its public point on the PUKCC.
    /// A scalar outside `[1, n-1]` is [`ErrorKind::InvalidInput`].
    pub fn import_signing_key(
        &mut self,
        raw: &[u8; 32],
    ) -> Result<SigningKey<EcdsaP256, Same5xP256Key>, ErrorKind> {
        let mut public = [0; 64];
        self.pukcc.p256_public_key(raw, &mut public)?;
        Ok(SigningKey::new(Same5xP256Key {
            scalar: Zeroizing::new(*raw),
            public,
        }))
    }
}

impl ErrorType for Same5xSigner<'_> {
    type Error = ErrorKind;
}

impl SignParams<EcdsaP256> for Same5xSigner<'_> {
    type SigningKey = Same5xP256Key;
}

impl Sign<EcdsaP256> for Same5xSigner<'_> {
    fn public_key(
        &mut self,
        key: &SigningKey<EcdsaP256, Same5xP256Key>,
        out: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        *out = key.as_inner().public;
        Ok(())
    }

    fn sign(
        &mut self,
        key: &SigningKey<EcdsaP256, Same5xP256Key>,
        input: &[u8; 32],
        entropy: &[u8; 32],
        signature: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        signature.fill(0);
        let key = key.as_inner();
        // Reduce the 256-bit prehash modulo n (public, and below 2n).
        let digest = reduce_once(input);
        let mut nonces = NonceGenerator::new(self.icm, &key.scalar, &digest, entropy)?;
        for _ in 0..NONCE_ATTEMPTS {
            let candidate = nonces.candidate(self.icm)?;
            if pukcc::p256::p256_scalar_valid(&candidate) {
                let mut result = [0; 64];
                let accepted = pukcc::p256::ecdsa_p256_sign(
                    &self.pukcc.hw,
                    &key.scalar,
                    &digest,
                    &candidate,
                    &mut result,
                )
                .map_err(|_| ErrorKind::Backend)?;
                // No known input reaches a rejection: it needs a k whose r or
                // s is zero, which occurs with probability about 2^-255.
                if accepted && result[..32] != [0; 32] && result[32..] != [0; 32] {
                    // The public key was derived on import, so only the
                    // signature needs checking.
                    if !pukcc::ecdsa_p256_verify(&self.pukcc.hw, &key.public, input, &result)
                        .map_err(|_| ErrorKind::Backend)?
                    {
                        return Err(ErrorKind::Backend);
                    }
                    *signature = result;
                    return Ok(());
                }
            }
            nonces.advance(self.icm)?;
        }
        Err(ErrorKind::Backend)
    }
}

fn reduce_once(input: &[u8; 32]) -> [u8; 32] {
    let mut digest = *input;
    if !pukcc::p256::less_than_order(&digest) {
        let mut borrow = 0;
        for (byte, limit) in digest.iter_mut().zip(pukcc::p256::P256_N).rev() {
            let difference = u16::from(*byte).wrapping_sub(u16::from(limit) + borrow);
            *byte = difference as u8;
            borrow = difference >> 15;
        }
    }
    digest
}

/// RFC 6979 §3.2 HMAC-DRBG state for one signature, with the caller's hedge
/// added to the seed as §3.6 allows. The hedge is never used as `k` itself.
struct NonceGenerator {
    k: Zeroizing<[u8; 32]>,
    v: Zeroizing<[u8; 32]>,
}

impl NonceGenerator {
    /// Steps (b) to (g): seed K and V from the key, the reduced prehash and
    /// the hedge.
    fn new(
        icm: &mut Same5xIcm,
        scalar: &[u8; 32],
        digest: &[u8; 32],
        entropy: &[u8; 32],
    ) -> Result<Self, ErrorKind> {
        let mut state = Self {
            k: Zeroizing::new([0; 32]),
            v: Zeroizing::new([1; 32]),
        };
        let mut next = Zeroizing::new([0; 32]);
        for separator in [0, 1] {
            icm.hmac_sha256(
                &state.k[..],
                &[&state.v[..], &[separator], scalar, digest, entropy],
                &mut next,
            )?;
            state.k.copy_from_slice(&next[..]);
            icm.hmac_sha256(&state.k[..], &[&state.v[..]], &mut next)?;
            state.v.copy_from_slice(&next[..]);
        }
        Ok(state)
    }

    /// Step (h.2): V = HMAC_K(V). With qlen = hlen = 256, V is the candidate.
    fn candidate(&mut self, icm: &mut Same5xIcm) -> Result<Zeroizing<[u8; 32]>, ErrorKind> {
        let mut next = Zeroizing::new([0; 32]);
        icm.hmac_sha256(&self.k[..], &[&self.v[..]], &mut next)?;
        self.v.copy_from_slice(&next[..]);
        Ok(next)
    }

    /// Step (h.3), taken after a candidate outside [1, n-1] or one that gave
    /// r = 0 or s = 0: K = HMAC_K(V || 0x00), V = HMAC_K(V).
    fn advance(&mut self, icm: &mut Same5xIcm) -> Result<(), ErrorKind> {
        let mut next = Zeroizing::new([0; 32]);
        icm.hmac_sha256(&self.k[..], &[&self.v[..], &[0]], &mut next)?;
        self.k.copy_from_slice(&next[..]);
        icm.hmac_sha256(&self.k[..], &[&self.v[..]], &mut next)?;
        self.v.copy_from_slice(&next[..]);
        Ok(())
    }
}
