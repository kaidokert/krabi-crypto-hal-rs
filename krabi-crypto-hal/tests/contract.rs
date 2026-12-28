//! Contract tests exercising the traits with non-cryptographic mock
//! implementations.

use krabi_crypto_hal::alg::{
    AeadAlg, Aes128, Aes128Ccm4, Aes128Ccm8, Aes128Gcm, Aes256, Aes256Gcm, BlockAlg, ByteArray,
    ChaCha20Poly1305, DhAlg, EcdsaP256, EcdsaP384, Ed25519, HashAlg, P256, P384, PublicExp,
    RsaPss2048Sha256, RsaPss3072Sha256, RsaPss4096Sha256, Sha3_256, Sha3_384, Sha3_512, Sha256,
    Sha384, Sha512, SigAlg, X25519,
};
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, AeadParams, BlockCipherEnc, BlockImportKey, BlockParams,
    Error as _, ErrorKind, ErrorType, Hash, HashParams, HashSnapshot, Hkdf, Key, KeyExchange,
    KxParams, ModExp, Secret, Sign, SignParams, SigningKey, State, Verify, VerifyError,
};

#[derive(Default)]
struct Mock {
    slots_in_use: u8,
    calls: u32,
    open_hashes: u8,
    fail_update: bool,
}

impl ErrorType for Mock {
    type Error = ErrorKind;
}

// One inner key type for three modes: the algorithm tag distinguishes them.
macro_rules! aead_mode {
    ($alg:ty, $id:expr) => {
        impl AeadParams<$alg> for Mock {
            type Key = [u8; 16];
        }
        impl Aead<$alg> for Mock {
            fn seal(
                &mut self,
                key: &Key<$alg, [u8; 16]>,
                nonce: &<$alg as AeadAlg>::Nonce,
                _aad: &[u8],
                buf: &mut [u8],
                tag: &mut <$alg as AeadAlg>::Tag,
            ) -> Result<(), ErrorKind> {
                self.calls += 1;
                if self.fail_update {
                    tag.fill(0);
                    return Err(ErrorKind::Backend);
                }
                for b in buf.iter_mut() {
                    *b ^= key.as_inner()[0] ^ nonce[0];
                }
                tag.fill($id);
                Ok(())
            }
            fn open(
                &mut self,
                key: &Key<$alg, [u8; 16]>,
                nonce: &<$alg as AeadAlg>::Nonce,
                _aad: &[u8],
                buf: &mut [u8],
                tag: &<$alg as AeadAlg>::Tag,
            ) -> Result<(), AeadError> {
                if tag.iter().any(|&t| t != $id) {
                    buf.fill(0);
                    return Err(AeadError);
                }
                for b in buf.iter_mut() {
                    *b ^= key.as_inner()[0] ^ nonce[0];
                }
                Ok(())
            }
            fn destroy_key(&mut self, _key: Key<$alg, [u8; 16]>) -> Result<(), ErrorKind> {
                self.slots_in_use -= 1;
                Ok(())
            }
        }
        impl AeadImportKey<$alg> for Mock {
            fn import_key(&mut self, raw: &[u8; 16]) -> Result<Key<$alg, [u8; 16]>, ErrorKind> {
                self.slots_in_use += 1;
                Ok(Key::new(*raw))
            }
        }
    };
}
aead_mode!(Aes128Gcm, 1);
aead_mode!(Aes128Ccm8, 8);
aead_mode!(Aes128Ccm4, 4);

impl BlockParams<Aes128> for Mock {
    type Key = [u8; 16];
}

impl BlockCipherEnc<Aes128> for Mock {
    fn encrypt_blocks(
        &mut self,
        key: &Key<Aes128, [u8; 16]>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), ErrorKind> {
        for block in blocks {
            for (b, k) in block.iter_mut().zip(key.as_inner()) {
                *b ^= k;
            }
        }
        Ok(())
    }
}

impl BlockImportKey<Aes128> for Mock {
    fn import_block_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128, [u8; 16]>, ErrorKind> {
        Ok(Key::new(*raw))
    }
}

impl HashParams<Sha256> for Mock {
    type State = u32;
}

impl Hash<Sha256> for Mock {
    fn init(&mut self) -> Result<State<Sha256, u32>, ErrorKind> {
        self.open_hashes += 1;
        Ok(State::new(0))
    }

    fn update(&mut self, state: &mut State<Sha256, u32>, data: &[u8]) -> Result<(), ErrorKind> {
        if self.fail_update {
            return Err(ErrorKind::Backend);
        }
        *state.as_inner_mut() += data.iter().map(|&b| u32::from(b)).sum::<u32>();
        Ok(())
    }

    fn discard_state(&mut self, _state: State<Sha256, u32>) -> Result<(), ErrorKind> {
        self.open_hashes -= 1;
        Ok(())
    }

    fn finalize(&mut self, state: State<Sha256, u32>, out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        self.open_hashes -= 1;
        out.fill(0);
        out[..4].copy_from_slice(&state.into_inner().to_be_bytes());
        Ok(())
    }
}

impl HashSnapshot<Sha256> for Mock {
    fn snapshot(
        &mut self,
        state: &State<Sha256, u32>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        out.fill(0);
        out[..4].copy_from_slice(&state.as_inner().to_be_bytes());
        Ok(())
    }
}

impl Hkdf<Sha256> for Mock {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        prk.fill(salt.len() as u8 ^ ikm.len() as u8);
        Ok(())
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        if out.len() > 255 * 32 {
            return Err(ErrorKind::Length);
        }
        out.fill(prk[0] ^ info.len() as u8);
        Ok(())
    }
}

impl KxParams<P256> for Mock {
    type Secret = u8;
}

impl KeyExchange<P256> for Mock {
    fn generate(
        &mut self,
        entropy: &[u8; 32],
        public: &mut [u8; 64],
    ) -> Result<Secret<P256, u8>, ErrorKind> {
        if entropy == &[0; 32] {
            return Err(ErrorKind::InvalidInput);
        }
        if self.slots_in_use == 2 {
            return Err(ErrorKind::NoSlot);
        }
        self.slots_in_use += 1;
        public.fill(entropy[0]);
        Ok(Secret::new(self.slots_in_use))
    }

    fn agree(
        &mut self,
        secret: Secret<P256, u8>,
        peer: &[u8; 64],
        shared: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        self.slots_in_use -= 1;
        if peer == &[0xff; 64] {
            return Err(ErrorKind::InvalidInput);
        }
        shared.fill(peer[0] ^ secret.into_inner());
        Ok(())
    }

    fn discard_secret(&mut self, _secret: Secret<P256, u8>) -> Result<(), ErrorKind> {
        self.slots_in_use -= 1;
        Ok(())
    }
}

impl KxParams<X25519> for Mock {
    type Secret = [u8; 32];
}

impl KeyExchange<X25519> for Mock {
    fn generate(
        &mut self,
        entropy: &[u8; 32],
        public: &mut [u8; 32],
    ) -> Result<Secret<X25519, [u8; 32]>, ErrorKind> {
        *public = *entropy;
        Ok(Secret::new(*entropy))
    }

    fn agree(
        &mut self,
        secret: Secret<X25519, [u8; 32]>,
        peer: &[u8; 32],
        shared: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        let secret = secret.into_inner();
        for ((s, a), b) in shared.iter_mut().zip(secret).zip(peer) {
            *s = a ^ b;
        }
        Ok(())
    }
}

// Single-octet arithmetic, enough to exercise the modular operand rules.
fn mock_modexp(
    base: &[u8],
    exponent: &[u8],
    modulus: &[u8],
    out: &mut [u8],
) -> Result<(), ErrorKind> {
    let &[m] = modulus else {
        return Err(ErrorKind::Length);
    };
    if out.len() != 1 || base.len() != 1 || exponent.len() != 1 {
        return Err(ErrorKind::Length);
    }
    if m == 0 || m & 1 == 0 || m < 3 {
        return Err(ErrorKind::InvalidInput);
    }
    let b = base[0];
    if b >= m {
        return Err(ErrorKind::InvalidInput);
    }
    let e = exponent[0];
    let (b, m) = (u16::from(b), u16::from(m));
    out[0] = (0..e).fold(1u16, |acc, _| acc * b % m) as u8;
    Ok(())
}

impl ModExp<PublicExp> for Mock {
    fn exp(
        &mut self,
        base: &[u8],
        exponent: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), ErrorKind> {
        mock_modexp(base, exponent, modulus, out)
    }
}

fn ccm8_roundtrip<E: Aead<Aes128Ccm8>>(
    engine: &mut E,
    key: &Key<Aes128Ccm8, E::Key>,
    buf: &mut [u8],
) -> Result<(), ErrorKind> {
    let nonce = [7u8; 13];
    let mut tag = [0u8; 8];
    engine
        .seal(key, &nonce, &[], buf, &mut tag)
        .map_err(|e| e.kind())?;
    engine
        .open(key, &nonce, &[], buf, &tag)
        .map_err(|_| ErrorKind::Backend)
}

// Take `E` by value so callers can pass either an owned machine or `&mut M`
// through the blanket impl.
fn by_value_aead<E: AeadImportKey<Aes128Ccm8>>(
    mut engine: E,
    raw_key: &[u8; 16],
    buf: &mut [u8],
) -> Result<(), ErrorKind> {
    let key = engine.import_key(raw_key).map_err(|e| e.kind())?;
    let nonce = [7u8; 13];
    let mut tag = [0u8; 8];
    let res = engine
        .seal(&key, &nonce, &[], buf, &mut tag)
        .map_err(|e| e.kind())
        .and_then(|()| {
            engine
                .open(&key, &nonce, &[], buf, &tag)
                .map_err(|_| ErrorKind::Backend)
        });
    engine.destroy_key(key).map_err(|e| e.kind())?;
    res
}

fn by_value_hash<E: Hash<Sha256>>(mut engine: E, data: &[u8]) -> Result<[u8; 32], E::Error> {
    let mut out = [0u8; 32];
    engine.digest(data, &mut out)?;
    Ok(out)
}

fn by_value_block<E: BlockImportKey<Aes128>>(
    mut engine: E,
    raw_key: &[u8; 16],
    block: &mut [u8; 16],
) -> Result<(), E::Error> {
    let key = engine.import_block_key(raw_key)?;
    engine.encrypt_block(&key, block)?;
    engine.destroy_block_key(key)
}

fn by_value_kx<G: DhAlg, E: KeyExchange<G>>(
    mut engine: E,
    entropy: &G::Entropy,
    peer: &G::Public,
) -> Result<(G::Public, G::Shared), E::Error> {
    let mut public = G::Public::zeroed();
    let secret = engine.generate(entropy, &mut public)?;
    let mut shared = G::Shared::zeroed();
    engine.agree(secret, peer, &mut shared)?;
    Ok((public, shared))
}

fn by_value_modexp<E: ModExp<PublicExp>>(
    mut engine: E,
    base: &[u8],
    exponent: &[u8],
    modulus: &[u8],
    out: &mut [u8],
) -> Result<(), E::Error> {
    engine.exp(base, exponent, modulus, out)
}

fn by_value_hkdf<E: Hkdf<Sha256>>(
    mut engine: E,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), E::Error> {
    let mut prk = [0u8; 32];
    engine.extract(salt, ikm, &mut prk)?;
    engine.expand(&prk, info, out)
}

fn expected_digest(sum: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..4].copy_from_slice(&sum.to_be_bytes());
    out
}

#[test]
fn aead_modes_resolve_from_the_key_alone() {
    let mut m = Mock::default();
    let gcm: Key<Aes128Gcm, _> = m.import_key(&[1; 16]).unwrap();
    let ccm8: Key<Aes128Ccm8, _> = m.import_key(&[2; 16]).unwrap();
    let ccm4: Key<Aes128Ccm4, _> = m.import_key(&[3; 16]).unwrap();
    let mut buf = *b"frame";

    let mut t16 = [0u8; 16];
    m.seal(&gcm, &[0; 12], &[], &mut buf, &mut t16).unwrap();
    let mut t8 = [0u8; 8];
    m.seal(&ccm8, &[0; 13], &[], &mut buf, &mut t8).unwrap();
    let mut t4 = [0u8; 4];
    m.seal(&ccm4, &[0; 13], &[], &mut buf, &mut t4).unwrap();

    assert_eq!((t16[0], t8[0], t4[0]), (1, 8, 4));
    assert_eq!(m.calls, 3);

    let mut via_ref = *b"payload";
    by_value_aead(&mut m, &[4; 16], &mut via_ref).unwrap();
    assert_eq!(&via_ref, b"payload");
    let mut owned = *b"payload";
    by_value_aead(Mock::default(), &[4; 16], &mut owned).unwrap();
    assert_eq!(&owned, b"payload");

    m.destroy_key(gcm).unwrap();
    m.destroy_key(ccm8).unwrap();
    m.destroy_key(ccm4).unwrap();
    assert_eq!(m.slots_in_use, 0);
}

#[test]
fn many_aead_keys_one_machine() {
    let mut m = Mock::default();
    let keys: [Key<Aes128Ccm8, _>; 4] =
        core::array::from_fn(|i| m.import_key(&[i as u8 + 1; 16]).unwrap());
    for key in &keys {
        let mut buf = *b"payload";
        ccm8_roundtrip(&mut m, key, &mut buf).unwrap();
        assert_eq!(&buf, b"payload");
    }
    for key in keys {
        m.destroy_key(key).unwrap();
    }
    assert_eq!(m.slots_in_use, 0);
}

#[test]
fn aead_failures_wipe_outputs_and_return_opaque_error() {
    let mut m = Mock::default();
    let key: Key<Aes128Gcm, _> = m.import_key(&[1; 16]).unwrap();
    let mut buf = *b"secret";
    assert_eq!(
        m.open(&key, &[0; 12], &[], &mut buf, &[0xff; 16]),
        Err(AeadError)
    );
    assert_eq!(buf, [0; 6]);

    m.fail_update = true;
    let mut tag = [0xaa; 16];
    assert_eq!(
        m.seal(&key, &[0; 12], &[], &mut buf, &mut tag),
        Err(ErrorKind::Backend)
    );
    assert_eq!(tag, [0; 16]);
    m.destroy_key(key).unwrap();

    let err = AeadError::from(EngineFault::Timeout);
    let copied = err;
    assert_eq!(copied, err);
    let dyn_err: &dyn core::error::Error = &err;
    assert!(!format!("{dyn_err}").is_empty());
}

#[test]
fn two_hashes_and_a_snapshot() {
    let mut m = Mock::default();
    let mut a = m.init().unwrap();
    let mut b = m.init().unwrap();
    m.update(&mut a, &[1, 2]).unwrap();
    m.update(&mut b, &[10]).unwrap();
    let mut mid = [0xaa; 32];
    <&mut Mock as HashSnapshot<Sha256>>::snapshot(&mut &mut m, &a, &mut mid).unwrap();
    let cloned = a.clone();
    assert_eq!(cloned.into_inner(), 3);
    m.update(&mut a, &[3]).unwrap();
    let (mut ea, mut eb) = ([0xaa; 32], [0xaa; 32]);
    m.finalize(a, &mut ea).unwrap();
    m.finalize(b, &mut eb).unwrap();
    assert_eq!(mid, expected_digest(3));
    assert_eq!(ea, expected_digest(6));
    assert_eq!(eb, expected_digest(10));
    assert_eq!(m.open_hashes, 0);
}

#[test]
fn default_methods_and_mut_ref_blanket_impl() {
    let mut m = Mock::default();
    assert_eq!(
        by_value_hash(&mut m, &[1, 2, 3]).unwrap(),
        expected_digest(6)
    );
    assert_eq!(
        by_value_hash(Mock::default(), &[4]).unwrap(),
        expected_digest(4)
    );

    let key = m.import_block_key(&[0xff; 16]).unwrap();
    let mut one = [1u8; 16];
    let mut many = [[1u8; 16]];
    m.encrypt_block(&key, &mut one).unwrap();
    m.encrypt_blocks(&key, &mut many).unwrap();
    assert_eq!(one, [0xfe; 16]);
    assert_eq!(many[0], [0xfe; 16]);
    m.destroy_block_key(key).unwrap();

    let mut via_ref = [1u8; 16];
    by_value_block(&mut m, &[0xff; 16], &mut via_ref).unwrap();
    assert_eq!(via_ref, [0xfe; 16]);
}

#[test]
fn failed_digest_releases_the_hash_session() {
    let mut m = Mock {
        fail_update: true,
        ..Mock::default()
    };
    let mut out = [0u8; 32];
    assert_eq!(m.digest(b"x", &mut out), Err(ErrorKind::Backend));
    assert_eq!(m.open_hashes, 0);
}

#[test]
fn algorithm_sizes() {
    fn hash_sizes<H: HashAlg>() -> (usize, usize) {
        assert_eq!(H::Digest::zeroed().as_ref().len(), H::Digest::LEN);
        (H::Digest::LEN, H::BLOCK_LEN)
    }
    fn aead_sizes<A: AeadAlg>() -> (usize, usize, usize) {
        (A::KeyBytes::LEN, A::Nonce::LEN, A::Tag::LEN)
    }
    fn block_sizes<B: BlockAlg>() -> (usize, usize) {
        (B::KeyBytes::LEN, B::Block::LEN)
    }
    assert_eq!(aead_sizes::<Aes128Gcm>(), (16, 12, 16));
    assert_eq!(aead_sizes::<Aes256Gcm>(), (32, 12, 16));
    assert_eq!(aead_sizes::<Aes128Ccm8>(), (16, 13, 8));
    assert_eq!(aead_sizes::<Aes128Ccm4>(), (16, 13, 4));
    assert_eq!(aead_sizes::<ChaCha20Poly1305>(), (32, 12, 16));
    assert_eq!(block_sizes::<Aes128>(), (16, 16));
    assert_eq!(block_sizes::<Aes256>(), (32, 16));
    assert_eq!(hash_sizes::<Sha256>(), (32, 64));
    assert_eq!(hash_sizes::<Sha384>(), (48, 128));
    assert_eq!(hash_sizes::<Sha512>(), (64, 128));
    assert_eq!(hash_sizes::<Sha3_256>(), (32, 136));
    assert_eq!(hash_sizes::<Sha3_384>(), (48, 104));
    assert_eq!(hash_sizes::<Sha3_512>(), (64, 72));

    fn group_sizes<G: DhAlg>() -> (usize, usize, usize) {
        (G::Entropy::LEN, G::Public::LEN, G::Shared::LEN)
    }
    assert_eq!(group_sizes::<X25519>(), (32, 32, 32));
    assert_eq!(group_sizes::<P256>(), (32, 64, 32));
    assert_eq!(group_sizes::<P384>(), (48, 96, 48));

    fn fixed_sig_sizes<S: SigAlg<Input: ByteArray>>() -> (usize, usize, usize, usize) {
        (
            S::Input::LEN,
            S::PublicKey::LEN,
            S::Signature::LEN,
            S::Entropy::LEN,
        )
    }
    assert_eq!(fixed_sig_sizes::<EcdsaP256>(), (32, 64, 64, 32));
    assert_eq!(fixed_sig_sizes::<EcdsaP384>(), (48, 96, 96, 48));
    assert_eq!(fixed_sig_sizes::<RsaPss2048Sha256>(), (32, 264, 256, 32));
    assert_eq!(fixed_sig_sizes::<RsaPss3072Sha256>(), (32, 392, 384, 32));
    assert_eq!(fixed_sig_sizes::<RsaPss4096Sha256>(), (32, 520, 512, 32));
    assert_eq!(
        (
            <Ed25519 as SigAlg>::PublicKey::LEN,
            <Ed25519 as SigAlg>::Signature::LEN,
            <Ed25519 as SigAlg>::Entropy::LEN,
        ),
        (32, 64, 32)
    );
}

#[test]
fn hkdf() {
    let mut m = Mock::default();
    let mut okm = [0u8; 42];
    by_value_hkdf(&mut m, &[], b"ikm", b"info", &mut okm).unwrap();
    assert_eq!(okm, [3 ^ 4; 42]);
    let mut big = vec![0u8; 255 * 32 + 1];
    assert_eq!(m.expand(&[0; 32], &[], &mut big), Err(ErrorKind::Length));
}

#[derive(Debug, PartialEq)]
enum EngineFault {
    Timeout,
    Status(u32),
}

impl krabi_crypto_hal::Error for EngineFault {
    fn kind(&self) -> ErrorKind {
        match self {
            EngineFault::Timeout | EngineFault::Status(_) => ErrorKind::Backend,
        }
    }
}

struct Engine {
    status: u32,
    timeout: bool,
}

impl ErrorType for Engine {
    type Error = EngineFault;
}

impl BlockParams<Aes128> for Engine {
    type Key = ();
}

impl BlockCipherEnc<Aes128> for Engine {
    fn encrypt_blocks(
        &mut self,
        _: &Key<Aes128, ()>,
        blocks: &mut [[u8; 16]],
    ) -> Result<(), EngineFault> {
        if blocks.is_empty() {
            return Ok(());
        }
        if self.timeout {
            return Err(EngineFault::Timeout);
        }
        if self.status != 0 {
            return Err(EngineFault::Status(self.status));
        }
        Ok(())
    }
}

// Generic over `E` so the test checks type-erasure of driver errors to `ErrorKind`.
fn encrypt_one<E: BlockCipherEnc<Aes128>>(
    machine: &mut E,
    key: &Key<Aes128, E::Key>,
) -> Result<(), ErrorKind> {
    let mut block = [0u8; 16];
    machine.encrypt_block(key, &mut block).map_err(|e| e.kind())
}

impl AeadParams<Aes128Gcm> for Engine {
    type Key = ();
}

impl Aead<Aes128Gcm> for Engine {
    fn seal(
        &mut self,
        _: &Key<Aes128Gcm, ()>,
        _: &[u8; 12],
        _: &[u8],
        _: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), EngineFault> {
        tag.fill(0);
        Ok(())
    }

    fn open(
        &mut self,
        _: &Key<Aes128Gcm, ()>,
        _: &[u8; 12],
        _: &[u8],
        _: &mut [u8],
        _: &[u8; 16],
    ) -> Result<(), AeadError> {
        Ok(())
    }
}

impl KxParams<X25519> for Engine {
    type Secret = ();
}

impl KeyExchange<X25519> for Engine {
    fn generate(
        &mut self,
        _: &[u8; 32],
        public: &mut [u8; 32],
    ) -> Result<Secret<X25519, ()>, EngineFault> {
        public.fill(0);
        Ok(Secret::new(()))
    }

    fn agree(
        &mut self,
        _: Secret<X25519, ()>,
        _: &[u8; 32],
        shared: &mut [u8; 32],
    ) -> Result<(), EngineFault> {
        shared.fill(0);
        Ok(())
    }
}

impl ModExp<PublicExp> for Engine {
    fn exp(
        &mut self,
        base: &[u8],
        _: &[u8],
        modulus: &[u8],
        out: &mut [u8],
    ) -> Result<(), EngineFault> {
        if out.len() != modulus.len() {
            return Err(EngineFault::Timeout);
        }
        if self.status != 0 {
            return Err(EngineFault::Status(self.status));
        }
        out.copy_from_slice(base);
        Ok(())
    }
}

impl SignParams<Ed25519> for Engine {
    type SigningKey = ();
}

impl Sign<Ed25519> for Engine {
    fn public_key(
        &mut self,
        _: &SigningKey<Ed25519, ()>,
        out: &mut [u8; 32],
    ) -> Result<(), EngineFault> {
        out.fill(0);
        Ok(())
    }

    fn sign(
        &mut self,
        _: &SigningKey<Ed25519, ()>,
        _: &[u8],
        _: &[u8; 32],
        sig: &mut [u8; 64],
    ) -> Result<(), EngineFault> {
        sig.fill(0);
        Ok(())
    }
}

#[test]
fn a_driver_error_keeps_its_detail_and_reports_a_kind() {
    let mut engine = Engine {
        status: 0x0d,
        timeout: false,
    };
    let key = Key::new(());
    assert_eq!(engine.encrypt_blocks(&key, &mut []), Ok(()));
    assert_eq!(engine.destroy_key(Key::<Aes128Gcm, _>::new(())), Ok(()));
    assert_eq!(engine.discard_secret(Secret::<X25519, _>::new(())), Ok(()));
    assert_eq!(engine.destroy_signing_key(SigningKey::new(())), Ok(()));
    assert_eq!(encrypt_one(&mut engine, &key), Err(ErrorKind::Backend));
    assert_eq!(
        engine.encrypt_block(&key, &mut [0; 16]),
        Err(EngineFault::Status(0x0d))
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut engine, &[1], &[1], &[7], &mut [0; 1]),
        Err(EngineFault::Status(0x0d))
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut engine, &[1], &[1], &[7], &mut [0; 2]),
        Err(EngineFault::Timeout)
    );
    engine.timeout = true;
    assert_eq!(
        <&mut Engine as BlockCipherEnc<Aes128>>::encrypt_blocks(
            &mut &mut engine,
            &key,
            &mut [[0; 16]]
        ),
        Err(EngineFault::Timeout)
    );
    assert_eq!(ErrorKind::Busy.kind(), ErrorKind::Busy);
    assert!(!format!("{}", ErrorKind::Backend).is_empty());
}

impl SignParams<EcdsaP256> for Mock {
    type SigningKey = u8;
}

impl Sign<EcdsaP256> for Mock {
    fn public_key(
        &mut self,
        key: &SigningKey<EcdsaP256, u8>,
        out: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        out.fill(*key.as_inner());
        Ok(())
    }

    fn sign(
        &mut self,
        key: &SigningKey<EcdsaP256, u8>,
        hash: &[u8; 32],
        entropy: &[u8; 32],
        sig: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        sig[..32].copy_from_slice(hash);
        sig[32..].fill(*key.as_inner() ^ entropy[0]);
        Ok(())
    }

    fn destroy_signing_key(&mut self, _key: SigningKey<EcdsaP256, u8>) -> Result<(), ErrorKind> {
        self.slots_in_use -= 1;
        Ok(())
    }
}

impl Verify<EcdsaP256> for Mock {
    fn verify(
        &mut self,
        hash: &[u8; 32],
        _public: &[u8; 64],
        sig: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        if self.fail_update {
            return Err(ErrorKind::Backend.into());
        }
        if sig[..32] == hash[..] {
            Ok(())
        } else {
            Err(VerifyError::Invalid)
        }
    }
}

impl SignParams<Ed25519> for Mock {
    type SigningKey = u8;
}

impl Sign<Ed25519> for Mock {
    fn public_key(
        &mut self,
        key: &SigningKey<Ed25519, u8>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        out.fill(*key.as_inner());
        Ok(())
    }

    fn sign(
        &mut self,
        key: &SigningKey<Ed25519, u8>,
        message: &[u8],
        _entropy: &[u8; 32],
        sig: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        sig.fill(*key.as_inner() ^ message.len() as u8);
        Ok(())
    }

    fn destroy_signing_key(&mut self, _key: SigningKey<Ed25519, u8>) -> Result<(), ErrorKind> {
        self.slots_in_use -= 1;
        Ok(())
    }
}

impl Verify<Ed25519> for Mock {
    fn verify(
        &mut self,
        message: &[u8],
        public: &[u8; 32],
        sig: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        if *sig == [public[0] ^ message.len() as u8; 64] {
            Ok(())
        } else {
            Err(VerifyError::Invalid)
        }
    }
}

struct RsaSlot {
    slot: u8,
    faulty: bool,
}

macro_rules! mock_rsa {
    ($alg:ty) => {
        impl SignParams<$alg> for Mock {
            type SigningKey = RsaSlot;
        }
        impl Sign<$alg> for Mock {
            fn public_key(
                &mut self,
                key: &SigningKey<$alg, RsaSlot>,
                out: &mut <$alg as SigAlg>::PublicKey,
            ) -> Result<(), ErrorKind> {
                let n_len = out.len() - 8;
                let (n, e) = out.split_at_mut(n_len);
                n.fill(0x80 | key.as_inner().slot);
                e.copy_from_slice(&65537u64.to_be_bytes());
                Ok(())
            }
            fn sign(
                &mut self,
                key: &SigningKey<$alg, RsaSlot>,
                input: &[u8; 32],
                entropy: &[u8; 32],
                signature: &mut <$alg as SigAlg>::Signature,
            ) -> Result<(), ErrorKind> {
                signature.fill(key.as_inner().slot ^ input[0] ^ entropy[0]);
                if key.as_inner().faulty {
                    signature.fill(0);
                    return Err(ErrorKind::Backend);
                }
                Ok(())
            }
            fn destroy_signing_key(
                &mut self,
                _key: SigningKey<$alg, RsaSlot>,
            ) -> Result<(), ErrorKind> {
                self.slots_in_use -= 1;
                Ok(())
            }
        }
    };
}
mock_rsa!(RsaPss2048Sha256);
mock_rsa!(RsaPss3072Sha256);

fn sign_with<S: SigAlg, M: Sign<S>>(
    mut machine: M,
    key: SigningKey<S, M::SigningKey>,
    input: &S::Input,
    entropy: &S::Entropy,
) -> Result<(S::PublicKey, S::Signature), M::Error> {
    let (mut public, mut sig) = (S::PublicKey::zeroed(), S::Signature::zeroed());
    machine.public_key(&key, &mut public)?;
    machine.sign(&key, input, entropy, &mut sig)?;
    machine.destroy_signing_key(key)?;
    Ok((public, sig))
}

fn verify_with<S: SigAlg, M: Verify<S>>(
    mut machine: M,
    input: &S::Input,
    public: &S::PublicKey,
    sig: &S::Signature,
) -> Result<(), VerifyError<M::Error>> {
    machine.verify(input, public, sig)
}

#[test]
fn sign_verify_and_key_release() {
    let mut m = Mock {
        slots_in_use: 1,
        ..Mock::default()
    };
    let key: SigningKey<EcdsaP256, u8> = SigningKey::new(9);
    let mut public = [0u8; 64];
    m.public_key(&key, &mut public).unwrap();
    assert_eq!(public, [9; 64]);
    let mut sig = [0u8; 64];
    m.sign(&key, &[3; 32], &[1; 32], &mut sig).unwrap();
    assert_eq!(sig[..32], [3; 32]);
    assert_eq!(sig[32..], [9 ^ 1; 32]);
    assert_eq!(
        Verify::<EcdsaP256>::verify(&mut m, &[3; 32], &public, &sig),
        Ok(())
    );
    assert_eq!(
        Verify::<EcdsaP256>::verify(&mut m, &[4; 32], &public, &sig),
        Err(VerifyError::Invalid)
    );
    m.fail_update = true;
    assert_eq!(
        Verify::<EcdsaP256>::verify(&mut m, &[3; 32], &public, &sig),
        Err(VerifyError::Machine(ErrorKind::Backend))
    );
    assert_eq!(
        verify_with::<EcdsaP256, _>(&mut m, &[3; 32], &public, &sig),
        Err(VerifyError::Machine(ErrorKind::Backend))
    );
    m.destroy_signing_key(key).unwrap();
    assert_eq!(m.slots_in_use, 0);

    fn assert_eq_bound<T: Eq>(_: &T) {}

    let invalid: VerifyError<ErrorKind> = VerifyError::Invalid;
    assert_eq_bound(&invalid);
    let invalid_copy = invalid;
    assert_eq!(invalid_copy, VerifyError::Invalid);
    assert_eq!(format!("{invalid}"), "invalid signature");
    assert!(core::error::Error::source(&invalid).is_none());

    let machine_err: VerifyError<ErrorKind> = ErrorKind::Backend.into();
    assert_eq!(machine_err, VerifyError::Machine(ErrorKind::Backend));
    assert_eq!(format!("{machine_err}"), format!("{}", ErrorKind::Backend));
    let source = core::error::Error::source(&machine_err).unwrap();
    assert_eq!(
        source.downcast_ref::<ErrorKind>(),
        Some(&ErrorKind::Backend)
    );

    let driver_err: VerifyError<EngineFault> = EngineFault::Status(0x0d).into();
    assert_eq!(driver_err, VerifyError::Machine(EngineFault::Status(0x0d)));
}

#[test]
fn generic_consumer_handles_prehash_and_whole_message_schemes() {
    let mut m = Mock {
        slots_in_use: 3,
        ..Mock::default()
    };
    for message in [&b"any length"[..], b""] {
        let (public, sig) =
            sign_with::<Ed25519, _>(&mut m, SigningKey::new(9), message, &[0; 32]).unwrap();
        assert_eq!(public, [9; 32]);
        assert_eq!(sig, [9 ^ message.len() as u8; 64]);
        assert_eq!(
            verify_with::<Ed25519, _>(&mut m, message, &public, &sig),
            Ok(())
        );
        assert_eq!(
            verify_with::<Ed25519, _>(&mut m, b"other", &public, &sig),
            Err(VerifyError::Invalid)
        );
    }
    let (public, sig) =
        sign_with::<EcdsaP256, _>(&mut m, SigningKey::new(9), &[3; 32], &[1; 32]).unwrap();
    assert_eq!(public, [9; 64]);
    assert_eq!(
        verify_with::<EcdsaP256, _>(&mut m, &[3; 32], &public, &sig),
        Ok(())
    );
    assert_eq!(m.slots_in_use, 0);
}

#[test]
fn rsa_signs_by_key_width_and_zeros_signature_on_fault() {
    let mut m = Mock {
        slots_in_use: 3,
        ..Mock::default()
    };
    let rsa2048: SigningKey<RsaPss2048Sha256, RsaSlot> = SigningKey::new(RsaSlot {
        slot: 2,
        faulty: false,
    });
    let rsa3072: SigningKey<RsaPss3072Sha256, RsaSlot> = SigningKey::new(RsaSlot {
        slot: 3,
        faulty: false,
    });
    let ecdsa: SigningKey<EcdsaP256, u8> = SigningKey::new(9);

    let mut ecdsa_sig = [0u8; 64];
    m.sign(&ecdsa, &[3; 32], &[1; 32], &mut ecdsa_sig).unwrap();
    m.destroy_signing_key(ecdsa).unwrap();

    let (pub2048, sig2048) = sign_with(&mut m, rsa2048, &[5; 32], &[1; 32]).unwrap();
    assert_eq!(pub2048[..256], [0x82; 256]);
    assert_eq!(pub2048[256..], 65537u64.to_be_bytes());
    assert_eq!(sig2048, [2 ^ 5 ^ 1; 256]);

    let (pub3072, sig3072) = sign_with(&mut m, rsa3072, &[5; 32], &[1; 32]).unwrap();
    assert_eq!(pub3072[..384], [0x83; 384]);
    assert_eq!(pub3072[384..], 65537u64.to_be_bytes());
    assert_eq!(sig3072, [3 ^ 5 ^ 1; 384]);
    assert_eq!(m.slots_in_use, 0);

    let faulty: SigningKey<RsaPss2048Sha256, RsaSlot> = SigningKey::new(RsaSlot {
        slot: 2,
        faulty: true,
    });
    let mut sig = [0xffu8; 256];
    assert_eq!(
        m.sign(&faulty, &[5; 32], &[1; 32], &mut sig),
        Err(ErrorKind::Backend)
    );
    assert_eq!(sig, [0; 256]);
}

#[test]
fn abandoned_secret_releases_its_slot() {
    let mut m = Mock::default();
    let mut public = [0u8; 64];
    let refused: Result<Secret<P256, _>, _> = m.generate(&[0; 32], &mut public);
    assert_eq!(refused.err(), Some(ErrorKind::InvalidInput));

    let a: Secret<P256, _> = m.generate(&[1; 32], &mut public).unwrap();
    let b: Secret<P256, _> = m.generate(&[2; 32], &mut public).unwrap();
    let full: Result<Secret<P256, _>, _> = m.generate(&[3; 32], &mut public);
    assert_eq!(full.err(), Some(ErrorKind::NoSlot));

    <&mut Mock as KeyExchange<P256>>::discard_secret(&mut &mut m, a).unwrap();
    let c: Secret<P256, _> = m.generate(&[3; 32], &mut public).unwrap();
    let mut shared = [0u8; 32];
    assert_eq!(
        m.agree(b, &[0xff; 64], &mut shared),
        Err(ErrorKind::InvalidInput)
    );
    assert_eq!(m.slots_in_use, 1);
    m.agree(c, &[0; 64], &mut shared).unwrap();
    assert_eq!(m.slots_in_use, 0);
}

#[test]
fn two_groups_on_one_machine_and_by_value_generic() {
    let mut m = Mock::default();
    let mut p256_public = [0u8; 64];
    let mut x_public = [0u8; 32];
    let p: Secret<P256, _> = m.generate(&[5; 32], &mut p256_public).unwrap();
    let x: Secret<X25519, _> = m.generate(&[6; 32], &mut x_public).unwrap();
    let mut shared = [0u8; 32];
    m.agree(x, &[1; 32], &mut shared).unwrap();
    assert_eq!(shared, [7; 32]);
    m.agree(p, &[0; 64], &mut shared).unwrap();
    assert_eq!(m.slots_in_use, 0);

    let (pub_ref, shared_ref) = by_value_kx::<X25519, _>(&mut m, &[6; 32], &[1; 32]).unwrap();
    assert_eq!(pub_ref, [6; 32]);
    assert_eq!(shared_ref, [7; 32]);
    let (pub_owned, shared_owned) =
        by_value_kx::<P256, _>(Mock::default(), &[5; 32], &[2; 64]).unwrap();
    assert_eq!(pub_owned, [5; 64]);
    assert_eq!(shared_owned, [2 ^ 1; 32]);
}

#[test]
fn modular_operand_rules_and_by_value_generic() {
    let mut m = Mock::default();
    let mut out = [0u8; 1];
    ModExp::<PublicExp>::exp(&mut m, &[3], &[2], &[7], &mut out).unwrap();
    assert_eq!(out, [2]);
    // Exponents are magnitudes and may exceed the modulus.
    ModExp::<PublicExp>::exp(&mut m, &[3], &[10], &[7], &mut out).unwrap();
    assert_eq!(out, [4]);
    ModExp::<PublicExp>::exp(&mut m, &[0], &[0], &[7], &mut out).unwrap();
    assert_eq!(out, [1]);

    out = [0];
    by_value_modexp(&mut m, &[3], &[2], &[7], &mut out).unwrap();
    assert_eq!(out, [2]);
    out = [0];
    by_value_modexp(Mock::default(), &[3], &[2], &[7], &mut out).unwrap();
    assert_eq!(out, [2]);

    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[9], &[1], &[7], &mut out),
        Err(ErrorKind::InvalidInput)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[7], &[1], &[7], &mut out),
        Err(ErrorKind::InvalidInput)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[1], &[1], &[8], &mut out),
        Err(ErrorKind::InvalidInput)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[0], &[1], &[1], &mut out),
        Err(ErrorKind::InvalidInput)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[1], &[1], &[], &mut []),
        Err(ErrorKind::Length)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[1], &[1], &[0x01, 0xf1], &mut [0; 2]),
        Err(ErrorKind::Length)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[1], &[1], &[7], &mut [0; 2]),
        Err(ErrorKind::Length)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[], &[1], &[7], &mut out),
        Err(ErrorKind::Length)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[0, 1], &[1], &[7], &mut out),
        Err(ErrorKind::Length)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[3], &[], &[7], &mut out),
        Err(ErrorKind::Length)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[3], &[0, 1], &[7], &mut out),
        Err(ErrorKind::Length)
    );
    assert_eq!(
        ModExp::<PublicExp>::exp(&mut m, &[], &[1], &[8], &mut out),
        Err(ErrorKind::Length)
    );
}
