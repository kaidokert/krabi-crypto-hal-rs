//! Algorithm and capability markers.
//!
//! Algorithm capability traits are parameterized by an algorithm marker so one
//! machine can implement several algorithms (for example, AES-128-GCM and
//! AES-128-CCM), and fixed-size algorithm inputs and outputs are `[u8; N]`
//! arrays. The provided markers are uninhabited enums; [`AeadAlg`],
//! [`BlockAlg`], [`HashAlg`], [`DhAlg`], and [`SigAlg`] are open traits so
//! other crates can define additional algorithms, while [`ExpKind`] is sealed
//! for [`ModExp`](crate::ModExp).

mod sealed {
    pub trait Sealed {}
    impl<const N: usize> Sealed for [u8; N] {}

    pub trait ExpKindSealed {}
    impl ExpKindSealed for super::PublicExp {}
}

/// A fixed-size octet array used for fixed-length algorithm inputs and
/// outputs.
///
/// Implemented only for `[u8; N]`; sealed so `LEN` always equals the slice
/// length and trait methods can be added without breaking external
/// implementations.
pub trait ByteArray: AsRef<[u8]> + AsMut<[u8]> + Sized + sealed::Sealed {
    /// Length in octets.
    const LEN: usize;
    /// An all-zero value (`Default` is not implemented for `[u8; N]` when
    /// `N > 32`).
    fn zeroed() -> Self;
}

impl<const N: usize> ByteArray for [u8; N] {
    const LEN: usize = N;
    fn zeroed() -> Self {
        [0; N]
    }
}

/// An AEAD algorithm with fixed key, nonce, and tag sizes.
pub trait AeadAlg {
    /// Raw key octet array.
    type KeyBytes: ByteArray;
    /// Nonce octet array.
    type Nonce: ByteArray;
    /// Detached authentication tag octet array.
    type Tag: ByteArray;
}

/// A block cipher.
pub trait BlockAlg {
    /// Raw key octet array.
    type KeyBytes: ByteArray;
    /// Single block octet array.
    type Block: ByteArray;
}

/// A hash function.
pub trait HashAlg {
    /// Input block size in octets, used by HMAC constructions.
    const BLOCK_LEN: usize;
    /// Digest output octet array.
    type Digest: ByteArray;
}

/// A Diffie-Hellman group.
pub trait DhAlg {
    /// Key-generation entropy octet array.
    type Entropy: ByteArray;
    /// Ephemeral public key octet array.
    type Public: ByteArray;
    /// Shared secret octet array.
    type Shared: ByteArray;
}

/// A signature scheme.
pub trait SigAlg {
    /// Value to sign or verify, passed by reference: `[u8; N]` for a
    /// fixed-size prehash, or `[u8]` for schemes that take a whole message.
    ///
    /// Unsized so both `[u8; N]` and `[u8]` can be passed as `&S::Input`
    /// without a lifetime parameter on `SigAlg`.
    type Input: ?Sized;
    /// Public key octet array.
    type PublicKey: ByteArray;
    /// Signature octet array.
    type Signature: ByteArray;
    /// Per-signature hedge entropy octet array.
    type Entropy: ByteArray;
}

macro_rules! marker {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub enum $name {}
    };
}

marker!(
    /// AES-128-GCM (NIST SP 800-38D): 16-octet key, 12-octet nonce, 16-octet
    /// tag.
    Aes128Gcm
);
impl AeadAlg for Aes128Gcm {
    type KeyBytes = [u8; 16];
    type Nonce = [u8; 12];
    type Tag = [u8; 16];
}

marker!(
    /// AES-256-GCM (NIST SP 800-38D): 32-octet key, 12-octet nonce, 16-octet
    /// tag.
    Aes256Gcm
);
impl AeadAlg for Aes256Gcm {
    type KeyBytes = [u8; 32];
    type Nonce = [u8; 12];
    type Tag = [u8; 16];
}

marker!(
    /// AES-128-CCM (RFC 3610; COSE algorithm 10, `AES-CCM-16-64-128`):
    /// 16-octet key, 13-octet nonce (`L = 2`), 8-octet tag.
    Aes128Ccm8
);
impl AeadAlg for Aes128Ccm8 {
    type KeyBytes = [u8; 16];
    type Nonce = [u8; 13];
    type Tag = [u8; 8];
}

marker!(
    /// IEEE 802.15.4 AES-128-CCM\* at MIC-32: 16-octet key, 13-octet nonce
    /// (`L = 2`), 4-octet tag.
    Aes128Ccm4
);
impl AeadAlg for Aes128Ccm4 {
    type KeyBytes = [u8; 16];
    type Nonce = [u8; 13];
    type Tag = [u8; 4];
}

marker!(
    /// ChaCha20-Poly1305 (RFC 8439): 32-octet key, 12-octet nonce, 16-octet
    /// tag.
    ChaCha20Poly1305
);
impl AeadAlg for ChaCha20Poly1305 {
    type KeyBytes = [u8; 32];
    type Nonce = [u8; 12];
    type Tag = [u8; 16];
}

marker!(
    /// AES with a 128-bit key.
    Aes128
);
impl BlockAlg for Aes128 {
    type KeyBytes = [u8; 16];
    type Block = [u8; 16];
}

marker!(
    /// AES with a 256-bit key.
    Aes256
);
impl BlockAlg for Aes256 {
    type KeyBytes = [u8; 32];
    type Block = [u8; 16];
}

marker!(
    /// SHA-256.
    Sha256
);
impl HashAlg for Sha256 {
    const BLOCK_LEN: usize = 64;
    type Digest = [u8; 32];
}

marker!(
    /// SHA-384.
    Sha384
);
impl HashAlg for Sha384 {
    const BLOCK_LEN: usize = 128;
    type Digest = [u8; 48];
}

marker!(
    /// SHA-512.
    Sha512
);
impl HashAlg for Sha512 {
    const BLOCK_LEN: usize = 128;
    type Digest = [u8; 64];
}

marker!(
    /// SHA3-256 (FIPS 202). The block length is the sponge rate.
    Sha3_256
);
impl HashAlg for Sha3_256 {
    const BLOCK_LEN: usize = 136;
    type Digest = [u8; 32];
}

marker!(
    /// SHA3-384 (FIPS 202). The block length is the sponge rate.
    Sha3_384
);
impl HashAlg for Sha3_384 {
    const BLOCK_LEN: usize = 104;
    type Digest = [u8; 48];
}

marker!(
    /// SHA3-512 (FIPS 202). The block length is the sponge rate.
    Sha3_512
);
impl HashAlg for Sha3_512 {
    const BLOCK_LEN: usize = 72;
    type Digest = [u8; 64];
}

marker!(
    /// X25519 (RFC 7748) with little-endian public keys and shared secrets.
    ///
    /// Implementations apply RFC 7748 §5 clamping in
    /// [`KeyExchange::generate`](crate::KeyExchange::generate) and mask the
    /// most significant bit of the peer's u-coordinate in
    /// [`KeyExchange::agree`](crate::KeyExchange::agree).
    X25519
);
impl DhAlg for X25519 {
    type Entropy = [u8; 32];
    type Public = [u8; 32];
    type Shared = [u8; 32];
}

marker!(
    /// NIST P-256 Diffie-Hellman group.
    ///
    /// Public keys are uncompressed affine `x || y` (big-endian, without the
    /// `0x04` SEC1 prefix); the shared secret is the big-endian `x`
    /// coordinate.
    P256
);
impl DhAlg for P256 {
    type Entropy = [u8; 32];
    type Public = [u8; 64];
    type Shared = [u8; 32];
}

marker!(
    /// ECDSA over NIST P-256 with a 32-octet prehash.
    ///
    /// Public keys are uncompressed affine `x || y` (big-endian, without the
    /// `0x04` SEC1 prefix) and signatures are big-endian `r || s`.
    EcdsaP256
);
impl SigAlg for EcdsaP256 {
    type Input = [u8; 32];
    type PublicKey = [u8; 64];
    type Signature = [u8; 64];
    type Entropy = [u8; 32];
}

marker!(
    /// NIST P-384 Diffie-Hellman group.
    ///
    /// Public keys are uncompressed affine `x || y` (big-endian, without the
    /// `0x04` SEC1 prefix); the shared secret is the big-endian `x`
    /// coordinate.
    P384
);
impl DhAlg for P384 {
    type Entropy = [u8; 48];
    type Public = [u8; 96];
    type Shared = [u8; 48];
}

marker!(
    /// ECDSA over NIST P-384 with a 48-octet prehash.
    ///
    /// Public keys are uncompressed affine `x || y` (big-endian, without the
    /// `0x04` SEC1 prefix) and signatures are big-endian `r || s`.
    EcdsaP384
);
impl SigAlg for EcdsaP384 {
    type Input = [u8; 48];
    type PublicKey = [u8; 96];
    type Signature = [u8; 96];
    type Entropy = [u8; 48];
}

marker!(
    /// Pure Ed25519 (RFC 8032), taking the whole message as input.
    ///
    /// RFC 8032 signing is deterministic; `entropy` may be used for internal
    /// side-channel blinding without altering the signature, or ignored.
    ///
    /// Verification must reject signatures whose `S` is not strictly below
    /// the group order. Other RFC 8032 §5.1.7 edge cases (cofactored vs.
    /// cofactorless equations, small-order points, and non-canonical point
    /// encodings) are left to the implementation, so two verifiers may differ
    /// on edge-case inputs that a conforming signer does not emit.
    Ed25519
);
impl SigAlg for Ed25519 {
    type Input = [u8];
    type PublicKey = [u8; 32];
    type Signature = [u8; 64];
    type Entropy = [u8; 32];
}

macro_rules! rsa_pss_sha256 {
    ($name:ident, $bits:literal, $len:literal, $pub_len:literal) => {
        marker!(
            #[doc = concat!(
                        "RSASSA-PSS (RFC 8017 §8.1) with a ", stringify!($bits), "-bit modulus, ",
                        "SHA-256 for the message digest and MGF1, and a 32-octet salt."
                    )]
            ///
            /// `Input` is the 32-octet SHA-256 digest of the message; the
            /// implementation performs EMSA-PSS encoding. Signatures are
            /// big-endian at the modulus length. Public keys are the
            /// big-endian modulus followed by an 8-octet big-endian public
            /// exponent.
            ///
            /// Implementations of [`Sign`](crate::Sign) for this marker must:
            /// - derive the PSS salt and any blinding factor independently
            ///   from `entropy` (or use an internal RNG) so published salt
            ///   bytes are not reused for blinding;
            /// - run private exponentiation in constant time (or blind it);
            /// - verify the signature against the public key before returning
            ///   it, returning an error with kind
            ///   [`ErrorKind::Backend`](crate::ErrorKind::Backend) on fault;
            /// - leave `signature` zeroed on any error.
            $name
        );
        impl SigAlg for $name {
            type Input = [u8; 32];
            type PublicKey = [u8; $pub_len];
            type Signature = [u8; $len];
            type Entropy = [u8; 32];
        }
    };
}

rsa_pss_sha256!(RsaPss2048Sha256, 2048, 256, 264);
rsa_pss_sha256!(RsaPss3072Sha256, 3072, 384, 392);
rsa_pss_sha256!(RsaPss4096Sha256, 4096, 512, 520);

/// Exponent visibility marker for [`ModExp`](crate::ModExp).
///
/// Sealed; implemented only for [`PublicExp`].
pub trait ExpKind: sealed::ExpKindSealed {}

marker!(
    /// Public exponent (for example, RSA verification and encryption). Running
    /// time may depend on the exponent.
    PublicExp
);
impl ExpKind for PublicExp {}
