use super::Rp2350Hash;
use krabi_crypto_hal::{ErrorKind, Hash, Hkdf, alg::Sha256};
use zeroize::{Zeroize, Zeroizing};

impl Rp2350Hash {
    fn hash_parts<'a>(
        &mut self,
        parts: impl IntoIterator<Item = &'a [u8]>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        let mut state = self.init()?;
        for part in parts {
            if let Err(e) = self.update(&mut state, part) {
                let _ = self.discard_state(state);
                return Err(e);
            }
        }
        self.finalize(state, out)
    }

    // The two passes are sequential, so one hardware stream suffices.
    fn hmac(&mut self, key: &[u8], parts: &[&[u8]], out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        let mut pad = Zeroizing::new([0; 64]);
        let mut inner = Zeroizing::new([0; 32]);
        if key.len() > 64 {
            self.digest(key, &mut inner)?;
            pad[..32].copy_from_slice(inner.as_ref());
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        for byte in pad.iter_mut() {
            *byte ^= 0x36;
        }
        self.hash_parts(
            core::iter::once(pad.as_slice()).chain(parts.iter().copied()),
            &mut inner,
        )?;
        for byte in pad.iter_mut() {
            *byte ^= 0x36 ^ 0x5c;
        }
        self.hash_parts([pad.as_slice(), inner.as_slice()], out)
    }
}

impl Hkdf<Sha256> for Rp2350Hash {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        prk.zeroize();
        self.hmac(salt, &[ikm], prk)
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        if out.is_empty() {
            return Ok(());
        }
        if out.len() > 255 * 32 {
            return Err(ErrorKind::Length);
        }
        self.require_idle()?;
        let mut prev = Zeroizing::new([0; 32]);
        let mut next = Zeroizing::new([0; 32]);
        for (counter, chunk) in (1u8..=255).zip(out.chunks_mut(32)) {
            let prefix = if counter == 1 {
                &[][..]
            } else {
                prev.as_slice()
            };
            if let Err(e) = self.hmac(prk, &[prefix, info, &[counter]], &mut next) {
                out.zeroize();
                return Err(e);
            }
            chunk.copy_from_slice(&next[..chunk.len()]);
            core::mem::swap(&mut prev, &mut next);
        }
        Ok(())
    }
}
