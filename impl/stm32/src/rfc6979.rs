//! Hedged RFC 6979 §3.2 / §3.6 HMAC-DRBG nonce generator for P-256.

use krabi_crypto_hal::ErrorKind;
use zeroize::Zeroizing;

use crate::p256::P256_N;

/// RFC 6979 §3.2 HMAC-DRBG state for one signature, with the caller's hedge
/// added to the seed as §3.6 allows. The hedge is never used as `k` itself.
pub(crate) struct NonceGenerator {
    k: Zeroizing<[u8; 32]>,
    v: Zeroizing<[u8; 32]>,
}

impl NonceGenerator {
    /// Steps (b) to (g): seed `K` and `V` from the key, reduced prehash, and hedge.
    pub(crate) fn new<F>(
        mut hmac: F,
        scalar: &[u8; 32],
        input: &[u8; 32],
        entropy: &[u8; 32],
    ) -> Result<Self, ErrorKind>
    where
        F: FnMut(&[u8; 32], &[&[u8]], &mut [u8; 32]) -> Result<(), ErrorKind>,
    {
        // RFC 6979 §2.3.4: the prehash is public and below twice the curve order.
        let mut digest = *input;
        if digest >= P256_N {
            let mut borrow = 0u16;
            for (byte, limit) in digest.iter_mut().zip(P256_N).rev() {
                let difference = u16::from(*byte).wrapping_sub(u16::from(limit) + borrow);
                *byte = difference as u8;
                borrow = difference >> 15;
            }
        }

        let mut state = Self {
            k: Zeroizing::new([0; 32]),
            v: Zeroizing::new([1; 32]),
        };
        let mut next = Zeroizing::new([0; 32]);
        for separator in [0u8, 1u8] {
            hmac(
                &state.k,
                &[&state.v[..], &[separator], scalar, &digest, entropy],
                &mut next,
            )?;
            state.k.copy_from_slice(&next[..]);
            hmac(&state.k, &[&state.v[..]], &mut next)?;
            state.v.copy_from_slice(&next[..]);
        }
        Ok(state)
    }

    /// Step (h.2): `V = HMAC_K(V)`. With `qlen = hlen = 256`, `V` is the candidate.
    pub(crate) fn candidate<F>(&mut self, mut hmac: F) -> Result<Zeroizing<[u8; 32]>, ErrorKind>
    where
        F: FnMut(&[u8; 32], &[&[u8]], &mut [u8; 32]) -> Result<(), ErrorKind>,
    {
        let mut next = Zeroizing::new([0; 32]);
        hmac(&self.k, &[&self.v[..]], &mut next)?;
        self.v.copy_from_slice(&next[..]);
        Ok(next)
    }

    /// Step (h.3), taken after a candidate outside `[1, n - 1]` or one that
    /// gave `r == 0` or `s == 0`: `K = HMAC_K(V || 0x00)`, `V = HMAC_K(V)`.
    pub(crate) fn advance<F>(&mut self, mut hmac: F) -> Result<(), ErrorKind>
    where
        F: FnMut(&[u8; 32], &[&[u8]], &mut [u8; 32]) -> Result<(), ErrorKind>,
    {
        let mut next = Zeroizing::new([0; 32]);
        hmac(&self.k, &[&self.v[..], &[0]], &mut next)?;
        self.k.copy_from_slice(&next[..]);
        hmac(&self.k, &[&self.v[..]], &mut next)?;
        self.v.copy_from_slice(&next[..]);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;

    fn soft_hmac(key: &[u8; 32], parts: &[&[u8]], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
        for part in parts {
            mac.update(part);
        }
        out.copy_from_slice(&mac.finalize().into_bytes());
        Ok(())
    }

    // Independently computed RFC 6979 §3.2 + §3.6 state transitions.
    const EXPECTED_NONCES: [[u8; 32]; 3] = [
        [
            0xdd, 0xc1, 0xc3, 0x62, 0xff, 0xa2, 0x4d, 0x58, 0x10, 0x6e, 0x44, 0x4b, 0x3a, 0x9e,
            0x90, 0xf8, 0x71, 0x11, 0x29, 0x31, 0xee, 0xdc, 0x9d, 0xdc, 0x22, 0x92, 0x43, 0x9d,
            0x98, 0xbe, 0xcc, 0xf4,
        ],
        [
            0xc6, 0xa9, 0x77, 0x17, 0x11, 0x62, 0x35, 0x95, 0x2c, 0xd6, 0xa4, 0x91, 0x6b, 0xb9,
            0x2b, 0x64, 0x23, 0x98, 0xec, 0xff, 0x39, 0xce, 0xa0, 0x57, 0xc4, 0xf5, 0x63, 0x58,
            0x73, 0x4a, 0x9b, 0xed,
        ],
        [
            0xf4, 0x3e, 0xd5, 0xa5, 0x4a, 0x66, 0x2e, 0x1e, 0x60, 0xb6, 0x5f, 0x90, 0x92, 0x25,
            0x3b, 0xf8, 0x3f, 0xfa, 0x0f, 0x2e, 0x62, 0x30, 0x64, 0xfc, 0x84, 0x1b, 0x54, 0xfb,
            0x51, 0x35, 0x6f, 0x7a,
        ],
    ];

    #[test]
    fn hedged_nonce_sequence_matches_reference() {
        let mut drbg = NonceGenerator::new(soft_hmac, &[1; 32], &[3; 32], &[4; 32]).unwrap();
        for expected in EXPECTED_NONCES {
            let got = drbg.candidate(soft_hmac).unwrap();
            assert_eq!(*got, expected);
            drbg.advance(soft_hmac).unwrap();
        }
    }
}
