//! `HASHCRYPT` adapter implementing SHA-256, HKDF-SHA256, AES-128 ECB, and
//! AES-128-GCM via programmed I/O (no DMA).

use krabi_crypto_hal::alg::{Aes128, Aes128Gcm, Sha256};
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, AeadParams, BlockCipherEnc, BlockImportKey, BlockParams,
    ErrorKind, ErrorType, Hash, HashParams, Hkdf, Key, State,
};
use lpc55_pac::HASHCRYPT;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::ghash::ghash;

const SHA256_BLOCK: usize = 64;
const SPIN_LIMIT: usize = 100_000;
const MAX_SHA256_BYTES: u64 = u64::MAX / 8;
/// NIST SP 800-38D maximum plaintext length: `(2^32 - 2) * 16` bytes.
const MAX_GCM_BYTES: u64 = ((1u64 << 32) - 2) * 16;

/// Imported AES-128-GCM key for [`Lpc55Hashcrypt`], zeroized on drop.
pub struct Lpc55AesGcmKey(Zeroizing<[u8; 16]>);

impl ZeroizeOnDrop for Lpc55AesGcmKey {}

/// Imported AES-128 block key for [`Lpc55Hashcrypt`], zeroized on drop.
pub struct Lpc55AesKey(Zeroizing<[u8; 16]>);

impl ZeroizeOnDrop for Lpc55AesKey {}

/// Running SHA-256 session bound to the single hardware context of
/// [`Lpc55Hashcrypt`].
///
/// The LPC55S6x `HASHCRYPT` peripheral has no mid-hash state reload register,
/// so starting a new hash or running an AES operation invalidates any
/// unfinalized `Sha256State`; subsequent calls with that stale state return
/// [`ErrorKind::InvalidInput`].
pub struct Sha256State {
    session_id: u64,
    tail: [u8; SHA256_BLOCK],
    tail_len: u8,
    length: u64,
    failed: bool,
}

impl Zeroize for Sha256State {
    fn zeroize(&mut self) {
        self.tail.zeroize();
        self.tail_len.zeroize();
        self.length.zeroize();
    }
}

impl Drop for Sha256State {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// Hardware `HASHCRYPT` machine owning the LPC55S6x `HASHCRYPT` peripheral.
///
/// The caller must enable the `HASHCRYPT` AHB clock (`SYSCON.AHBCLKCTRL2`) and
/// release its peripheral reset (`SYSCON.PRESETCTRL2`) before constructing this
/// adapter.
pub struct Lpc55Hashcrypt {
    peripheral: HASHCRYPT,
    mask_seed: u32,
    next_session_id: u64,
    active_hash_session: Option<u64>,
}

impl Lpc55Hashcrypt {
    /// Create an adapter owning the enabled `HASHCRYPT` peripheral.
    ///
    /// `mask_seed` seeds the peripheral's AES DPA `MASK` registers; take it
    /// from the hardware TRNG. Zero is replaced by a fixed non-zero seed.
    pub fn new(peripheral: HASHCRYPT, mask_seed: u32) -> Self {
        let mut machine = Self {
            peripheral,
            mask_seed: if mask_seed == 0 {
                0x9e37_79b9
            } else {
                mask_seed
            },
            next_session_id: 1,
            active_hash_session: None,
        };
        machine.clear_engine();
        machine
    }

    /// Clear engine state and release the underlying `HASHCRYPT` peripheral.
    pub fn free(mut self) -> HASHCRYPT {
        self.clear_engine();
        self.peripheral
    }

    /// HMAC-SHA256 over the concatenated `parts` (RFC 2104).
    pub fn hmac_sha256(
        &mut self,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        let result = self.hmac_inner(key, parts, out);
        if result.is_err() {
            out.zeroize();
        }
        result
    }

    fn hmac_inner(
        &mut self,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        let mut block = Zeroizing::new([0u8; SHA256_BLOCK]);
        if key.len() > SHA256_BLOCK {
            let mut digest = Zeroizing::new([0u8; 32]);
            self.digest(key, &mut digest)?;
            block[..32].copy_from_slice(&digest[..]);
        } else {
            block[..key.len()].copy_from_slice(key);
        }

        let mut pad = Zeroizing::new([0u8; SHA256_BLOCK]);
        for (p, k) in pad.iter_mut().zip(block.iter()) {
            *p = k ^ 0x36;
        }
        let mut inner = self.init()?;
        self.update(&mut inner, &pad[..])?;
        for part in parts {
            self.update(&mut inner, part)?;
        }
        let mut inner_digest = Zeroizing::new([0u8; 32]);
        self.finalize(inner, &mut inner_digest)?;

        for (p, k) in pad.iter_mut().zip(block.iter()) {
            *p = k ^ 0x5c;
        }
        let mut outer = self.init()?;
        self.update(&mut outer, &pad[..])?;
        self.update(&mut outer, &inner_digest[..])?;
        self.finalize(outer, out)
    }

    fn next_mask_word(&mut self) -> u32 {
        let seed = self.mask_seed;
        let mut next = seed;
        next ^= next << 13;
        next ^= next >> 17;
        next ^= next << 5;
        self.mask_seed = next;
        seed
    }

    /// Reset mode to disabled, clear masks, and invalidate any active hash
    /// session.
    fn clear_engine(&mut self) {
        self.active_hash_session = None;
        self.peripheral.ctrl.write(|w| w.new_hash().start());
        self.peripheral
            .ctrl
            .write(|w| w.new_hash().start().mode().disabled());
        self.peripheral.status.write(|w| w.error().set_bit());
        for m in &self.peripheral.mask {
            m.write(|w| unsafe { w.bits(0) });
        }
    }

    fn wait_waiting(&self) -> Result<(), ErrorKind> {
        for _ in 0..SPIN_LIMIT {
            let status = self.peripheral.status.read();
            if status.error().is_error() {
                return Err(ErrorKind::Backend);
            }
            if status.waiting().is_waiting() {
                return Ok(());
            }
        }
        Err(ErrorKind::Backend)
    }

    fn wait_digest(&self) -> Result<(), ErrorKind> {
        for _ in 0..SPIN_LIMIT {
            let status = self.peripheral.status.read();
            if status.error().is_error() {
                return Err(ErrorKind::Backend);
            }
            if status.digest().is_ready() {
                return Ok(());
            }
        }
        Err(ErrorKind::Backend)
    }

    fn feed_sha256_block(&self, block: &[u8; SHA256_BLOCK]) -> Result<(), ErrorKind> {
        self.wait_waiting()?;
        // UM11126 §44.6.7: in SHA-256 mode, words are written little-endian
        // into INDATA (each word's byte 0 is the first message byte).
        for chunk in block.as_chunks::<4>().0 {
            self.peripheral
                .indata
                .write(|w| unsafe { w.bits(u32::from_le_bytes(*chunk)) });
        }
        Ok(())
    }

    /// Configure `HASHCRYPT` for AES-128 ECB encryption and load `key`.
    fn setup_aes128_ecb(&mut self, key: &[u8; 16]) -> Result<(), ErrorKind> {
        self.active_hash_session = None;

        // Populate DPA masks before loading the key.
        for i in 0..4 {
            let word = self.next_mask_word();
            self.peripheral.mask[i].write(|w| unsafe { w.bits(word) });
        }

        self.peripheral.cryptcfg.write(|w| {
            w.aesmode()
                .ecb()
                .aesdecrypt()
                .encrypt()
                .aessecret()
                .normal_way()
                .aeskeysz()
                .bits_128()
                .msw1st_out()
                .set_bit()
                .swapkey()
                .set_bit()
                .swapdat()
                .set_bit()
                .msw1st()
                .set_bit()
        });

        // NEW_HASH must be written before switching into AES mode.
        self.peripheral.ctrl.write(|w| w.new_hash().start());
        self.peripheral
            .ctrl
            .write(|w| w.new_hash().start().mode().aes());

        self.wait_waiting()?;
        let words = key.as_chunks::<4>().0;
        self.peripheral
            .indata
            .write(|w| unsafe { w.bits(u32::from_le_bytes(words[0])) });
        for (idx, word) in words[1..].iter().enumerate() {
            self.peripheral.alias[idx].write(|w| unsafe { w.bits(u32::from_le_bytes(*word)) });
        }

        // Wait for key expansion to finish (WAITING=1, NEEDKEY=0).
        self.wait_waiting()?;
        if self.peripheral.status.read().needkey().is_need() {
            return Err(ErrorKind::Backend);
        }
        Ok(())
    }

    /// Encrypt a single 16-byte block in place after [`setup_aes128_ecb`].
    fn aes128_ecb_block(&self, block: &mut [u8; 16]) -> Result<(), ErrorKind> {
        self.wait_waiting()?;
        let words = block.as_chunks::<4>().0;
        self.peripheral
            .indata
            .write(|w| unsafe { w.bits(u32::from_le_bytes(words[0])) });
        for (idx, word) in words[1..].iter().enumerate() {
            self.peripheral.alias[idx].write(|w| unsafe { w.bits(u32::from_le_bytes(*word)) });
        }

        self.wait_digest()?;
        for (dst, reg) in block
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(self.peripheral.digest0[..4].iter())
        {
            *dst = reg.read().bits().to_be_bytes();
        }
        Ok(())
    }

    fn gcm_crypt(
        &mut self,
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        encrypt: bool,
    ) -> Result<Zeroizing<[u8; 16]>, ErrorKind> {
        if (buf.len() as u64) > MAX_GCM_BYTES {
            return Err(ErrorKind::Length);
        }

        let result = (|| {
            self.setup_aes128_ecb(key)?;

            // H = E_K(0^128)
            let mut h = Zeroizing::new([0u8; 16]);
            self.aes128_ecb_block(&mut h)?;

            // J_0 = nonce || 0x00000001
            let mut j0 = [0u8; 16];
            j0[..12].copy_from_slice(nonce);
            j0[15] = 1;
            let mut j0_mask = Zeroizing::new(j0);
            self.aes128_ecb_block(&mut j0_mask)?;

            let ghash_val = if encrypt {
                self.gcm_ctr_xor(nonce, buf)?;
                ghash(&h, aad, buf)
            } else {
                let g = ghash(&h, aad, buf);
                self.gcm_ctr_xor(nonce, buf)?;
                g
            };

            let mut tag = Zeroizing::new([0u8; 16]);
            for i in 0..16 {
                tag[i] = ghash_val[i] ^ j0_mask[i];
            }
            Ok(tag)
        })();

        self.clear_engine();
        result
    }

    fn gcm_ctr_xor(&self, nonce: &[u8; 12], buf: &mut [u8]) -> Result<(), ErrorKind> {
        let mut counter = [0u8; 16];
        counter[..12].copy_from_slice(nonce);
        let mut ctr: u32 = 2;
        let mut keystream = Zeroizing::new([0u8; 16]);

        for chunk in buf.chunks_mut(16) {
            counter[12..16].copy_from_slice(&ctr.to_be_bytes());
            ctr = ctr.wrapping_add(1);
            *keystream = counter;
            self.aes128_ecb_block(&mut keystream)?;
            for (b, k) in chunk.iter_mut().zip(keystream.iter()) {
                *b ^= *k;
            }
        }
        Ok(())
    }
}

impl ErrorType for Lpc55Hashcrypt {
    type Error = ErrorKind;
}

impl HashParams<Sha256> for Lpc55Hashcrypt {
    type State = Sha256State;
}

impl Hash<Sha256> for Lpc55Hashcrypt {
    fn init(&mut self) -> Result<State<Sha256, Sha256State>, ErrorKind> {
        let id = self.next_session_id;
        self.next_session_id = id.wrapping_add(1);
        if self.next_session_id == 0 {
            self.next_session_id = 1;
        }
        self.active_hash_session = Some(id);

        // NEW_HASH must be asserted before switching into SHA-256 mode.
        self.peripheral.ctrl.write(|w| w.new_hash().start());
        self.peripheral
            .ctrl
            .write(|w| w.new_hash().start().mode().sha2_256());

        Ok(State::new(Sha256State {
            session_id: id,
            tail: [0u8; SHA256_BLOCK],
            tail_len: 0,
            length: 0,
            failed: false,
        }))
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Sha256State>,
        mut data: &[u8],
    ) -> Result<(), ErrorKind> {
        let inner = state.as_inner_mut();
        if inner.failed {
            return Err(ErrorKind::Backend);
        }
        if self.active_hash_session != Some(inner.session_id) {
            inner.failed = true;
            return Err(ErrorKind::InvalidInput);
        }

        let result = (|| {
            inner.length = u64::try_from(data.len())
                .ok()
                .and_then(|n| inner.length.checked_add(n))
                .filter(|total| *total <= MAX_SHA256_BYTES)
                .ok_or(ErrorKind::Length)?;

            let tail_len = usize::from(inner.tail_len);
            if tail_len > 0 {
                let take = data.len().min(SHA256_BLOCK - tail_len);
                inner.tail[tail_len..tail_len + take].copy_from_slice(&data[..take]);
                data = &data[take..];
                if tail_len + take < SHA256_BLOCK {
                    inner.tail_len = (tail_len + take) as u8;
                    return Ok(());
                }
                self.feed_sha256_block(&inner.tail)?;
                inner.tail_len = 0;
            }

            let (blocks, rest) = data.as_chunks::<SHA256_BLOCK>();
            for block in blocks {
                self.feed_sha256_block(block)?;
            }

            inner.tail[..rest.len()].copy_from_slice(rest);
            inner.tail_len = rest.len() as u8;
            Ok(())
        })();

        if result.is_err() {
            inner.failed = true;
            self.clear_engine();
        }
        result
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Sha256State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        let inner = state.as_inner();
        if inner.failed {
            out.zeroize();
            return Err(ErrorKind::Backend);
        }
        if self.active_hash_session != Some(inner.session_id) {
            out.zeroize();
            return Err(ErrorKind::InvalidInput);
        }

        let result = (|| {
            let tail_len = usize::from(inner.tail_len);
            let mut pad = Zeroizing::new([0u8; 2 * SHA256_BLOCK]);
            pad[..tail_len].copy_from_slice(&inner.tail[..tail_len]);
            pad[tail_len] = 0x80;
            let total_pad = if tail_len < SHA256_BLOCK - 8 {
                SHA256_BLOCK
            } else {
                2 * SHA256_BLOCK
            };
            pad[total_pad - 8..total_pad].copy_from_slice(&(inner.length * 8).to_be_bytes());

            let (blocks, _) = pad[..total_pad].as_chunks::<SHA256_BLOCK>();
            for block in blocks {
                self.feed_sha256_block(block)?;
            }

            self.wait_digest()?;
            for (dst, reg) in out
                .as_chunks_mut::<4>()
                .0
                .iter_mut()
                .zip(self.peripheral.digest0.iter())
            {
                *dst = reg.read().bits().to_be_bytes();
            }
            Ok(())
        })();

        self.clear_engine();
        if result.is_err() {
            out.zeroize();
        }
        result
    }
}

impl Hkdf<Sha256> for Lpc55Hashcrypt {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        let zero_salt = [0u8; 32];
        let salt = if salt.is_empty() { &zero_salt } else { salt };
        self.hmac_sha256(salt, &[ikm], prk)
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        if out.len() > 255 * 32 {
            out.zeroize();
            return Err(ErrorKind::Length);
        }
        let mut previous = Zeroizing::new([0u8; 32]);
        let mut previous_len = 0usize;
        for (index, chunk) in out.chunks_mut(32).enumerate() {
            let counter = [(index + 1) as u8];
            let mut next = Zeroizing::new([0u8; 32]);
            if let Err(error) =
                self.hmac_sha256(prk, &[&previous[..previous_len], info, &counter], &mut next)
            {
                out.zeroize();
                return Err(error);
            }
            chunk.copy_from_slice(&next[..chunk.len()]);
            core::mem::swap(&mut previous, &mut next);
            previous_len = 32;
        }
        Ok(())
    }
}

impl BlockParams<Aes128> for Lpc55Hashcrypt {
    type Key = Lpc55AesKey;
}

impl BlockImportKey<Aes128> for Lpc55Hashcrypt {
    fn import_block_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128, Self::Key>, ErrorKind> {
        Ok(Key::new(Lpc55AesKey(Zeroizing::new(*raw))))
    }
}

impl BlockCipherEnc<Aes128> for Lpc55Hashcrypt {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, Self::Key>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), ErrorKind> {
        if blocks.is_empty() {
            return Ok(());
        }
        let result = (|| {
            self.setup_aes128_ecb(&key.as_inner().0)?;
            for block in blocks.iter_mut() {
                self.aes128_ecb_block(block)?;
            }
            Ok(())
        })();
        self.clear_engine();
        if result.is_err() {
            blocks.as_flattened_mut().zeroize();
        }
        result
    }
}

impl AeadParams<Aes128Gcm> for Lpc55Hashcrypt {
    type Key = Lpc55AesGcmKey;
}

impl AeadImportKey<Aes128Gcm> for Lpc55Hashcrypt {
    fn import_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128Gcm, Self::Key>, ErrorKind> {
        Ok(Key::new(Lpc55AesGcmKey(Zeroizing::new(*raw))))
    }
}

impl Aead<Aes128Gcm> for Lpc55Hashcrypt {
    fn seal(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), ErrorKind> {
        tag.zeroize();
        match self.gcm_crypt(&key.as_inner().0, nonce, aad, buf, true) {
            Ok(computed) => {
                *tag = *computed;
                Ok(())
            }
            Err(err) => {
                buf.zeroize();
                tag.zeroize();
                Err(err)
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
        let Ok(computed) = self.gcm_crypt(&key.as_inner().0, nonce, aad, buf, false) else {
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
