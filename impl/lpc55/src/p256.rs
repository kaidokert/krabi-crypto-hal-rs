//! NIST P-256 (`secp256r1`) ECDSA verification, ECDH key exchange, and hedged
//! RFC 6979 ECDSA signing accelerated by `Lpc55Casper` and `Lpc55Hashcrypt`.
//!
//! Field and scalar multiplications run on CASPER's 64x64 hardware MAC; point
//! addition and doubling use complete projective formulas for `a = -3` with
//! constant-time scalar multiplication.

use krabi_crypto_hal::alg::{EcdsaP256, P256};
use krabi_crypto_hal::{
    ErrorKind, ErrorType, KeyExchange, KxParams, Secret, Sign, SignParams, SigningKey, Verify,
    VerifyError,
};
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::casper::{Lpc55Casper, mont_n0_prime};
use crate::hashcrypt::Lpc55Hashcrypt;

type Limbs = [u64; 4];

const P_LIMBS: Limbs = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
const P_N0_PRIME: u64 = mont_n0_prime(P_LIMBS[0]);

const N_LIMBS: Limbs = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];
const N_N0_PRIME: u64 = mont_n0_prime(N_LIMBS[0]);

/// Curve parameter `b * 2^256 mod p` in Montgomery form.
const B_MONT: Limbs = [
    0xd89c_df62_29c4_bddf,
    0xacf0_05cd_7884_3090,
    0xe5a2_20ab_f721_2ed6,
    0xdc30_061d_0487_4834,
];
const GX_LIMBS: Limbs = [
    0xf4a1_3945_d898_c296,
    0x7703_7d81_2deb_33a0,
    0xf8bc_e6e5_63a4_40f2,
    0x6b17_d1f2_e12c_4247,
];
const GY_LIMBS: Limbs = [
    0xcbb6_4068_37bf_51f5,
    0x2bce_3357_6b31_5ece,
    0x8ee7_eb4a_7c0f_9e16,
    0x4fe3_42e2_fe1a_7f9b,
];

const ONE_LIMBS: Limbs = [1, 0, 0, 0];

/// `2^256 mod p` and `2^512 mod p` computed at compile time.
const P_R: Limbs = pow2_mod(&P_LIMBS, 256);
const P_R2: Limbs = pow2_mod(&P_LIMBS, 512);
/// `2^256 mod n` and `2^512 mod n` computed at compile time.
const N_R: Limbs = pow2_mod(&N_LIMBS, 256);
const N_R2: Limbs = pow2_mod(&N_LIMBS, 512);

/// `p - 2` for Fermat inversion in GF(p).
const P_MINUS_2: Limbs = [
    0xffff_ffff_ffff_fffd,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
/// `n - 2` for Fermat inversion in GF(n).
const N_MINUS_2: Limbs = [
    0xf3b9_cac2_fc63_254f,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];

/// Maximum RFC 6979 candidate nonces tried per signature.
const NONCE_ATTEMPTS: usize = 16;

/// One-use, zeroizing P-256 scalar for [`KeyExchange<P256>`].
pub struct P256Scalar(Zeroizing<[u8; 32]>);

impl ZeroizeOnDrop for P256Scalar {}

/// RAM-backed P-256 signing key for [`Lpc55Signer`], zeroized on drop.
pub struct Lpc55P256Key {
    scalar: Zeroizing<[u8; 32]>,
    public: [u8; 64],
}

impl ZeroizeOnDrop for Lpc55P256Key {}

/// P-256 ECDSA signer borrowing [`Lpc55Casper`] for elliptic-curve operations
/// and [`Lpc55Hashcrypt`] for hedged RFC 6979 nonce derivation.
pub struct Lpc55Signer<'a> {
    casper: &'a mut Lpc55Casper,
    hashcrypt: &'a mut Lpc55Hashcrypt,
}

impl<'a> Lpc55Signer<'a> {
    /// Create a signer backed by the given `CASPER` and `HASHCRYPT` adapters.
    pub fn new(casper: &'a mut Lpc55Casper, hashcrypt: &'a mut Lpc55Hashcrypt) -> Self {
        Self { casper, hashcrypt }
    }

    /// Import a big-endian P-256 secret scalar, deriving its uncompressed
    /// public key (`x || y`) on CASPER.
    pub fn import_signing_key(
        &mut self,
        raw: &[u8; 32],
    ) -> Result<SigningKey<EcdsaP256, Lpc55P256Key>, ErrorKind> {
        if self.casper.is_poisoned() {
            return Err(ErrorKind::Poisoned);
        }
        let mut scalar = Zeroizing::new(be32_to_limbs(raw));
        if !scalar_in_range(&scalar) {
            return Err(ErrorKind::InvalidInput);
        }
        let mut public = [0u8; 64];
        let result = (|| {
            let base = Point::generator(self.casper)?;
            let point = scalar_mul(self.casper, &scalar, &base)?;
            let (x, y) = point.to_affine(self.casper)?.ok_or(ErrorKind::Backend)?;
            limbs_to_be32(&x, &mut public[..32]);
            limbs_to_be32(&y, &mut public[32..]);
            Ok(())
        })();
        self.casper.scrub_ram();
        scalar.zeroize();
        result?;

        Ok(SigningKey::new(Lpc55P256Key {
            scalar: Zeroizing::new(*raw),
            public,
        }))
    }
}

impl ErrorType for Lpc55Signer<'_> {
    type Error = ErrorKind;
}

impl SignParams<EcdsaP256> for Lpc55Signer<'_> {
    type SigningKey = Lpc55P256Key;
}

impl Sign<EcdsaP256> for Lpc55Signer<'_> {
    fn public_key(
        &mut self,
        key: &SigningKey<EcdsaP256, Lpc55P256Key>,
        out: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        *out = key.as_inner().public;
        Ok(())
    }

    fn sign(
        &mut self,
        key: &SigningKey<EcdsaP256, Lpc55P256Key>,
        input: &[u8; 32],
        entropy: &[u8; 32],
        signature: &mut [u8; 64],
    ) -> Result<(), ErrorKind> {
        signature.fill(0);
        if self.casper.is_poisoned() {
            return Err(ErrorKind::Poisoned);
        }
        let key = key.as_inner();
        let digest_limbs = reduce_mod_n(&be32_to_limbs(input));
        let mut digest_be = [0u8; 32];
        limbs_to_be32(&digest_limbs, &mut digest_be);

        let d_limbs = Zeroizing::new(be32_to_limbs(&key.scalar[..]));
        let mut nonces = NonceGenerator::new(self.hashcrypt, &key.scalar, &digest_be, entropy)?;

        let result = (|| {
            let base = Point::generator(self.casper)?;
            let d_m = Zeroizing::new(
                self.casper
                    .mont_mul_4(&d_limbs, &N_R2, &N_LIMBS, N_N0_PRIME)?,
            );
            let z_m = self
                .casper
                .mont_mul_4(&digest_limbs, &N_R2, &N_LIMBS, N_N0_PRIME)?;

            for _ in 0..NONCE_ATTEMPTS {
                let candidate_bytes = nonces.candidate(self.hashcrypt)?;
                let k_limbs = Zeroizing::new(be32_to_limbs(&candidate_bytes[..]));
                if scalar_in_range(&k_limbs) {
                    let r_point = scalar_mul(self.casper, &k_limbs, &base)?;
                    if let Some((rx, _)) = r_point.to_affine(self.casper)? {
                        let r = reduce_mod_n(&rx);
                        if !is_zero(&r) {
                            let r_m = self.casper.mont_mul_4(&r, &N_R2, &N_LIMBS, N_N0_PRIME)?;
                            let k_m = Zeroizing::new(
                                self.casper
                                    .mont_mul_4(&k_limbs, &N_R2, &N_LIMBS, N_N0_PRIME)?,
                            );
                            let k_inv_m = Zeroizing::new(mont_pow(
                                self.casper,
                                &k_m,
                                &N_MINUS_2,
                                &N_LIMBS,
                                N_N0_PRIME,
                                &N_R,
                            )?);
                            let rd_m = Zeroizing::new(
                                self.casper.mont_mul_4(&r_m, &d_m, &N_LIMBS, N_N0_PRIME)?,
                            );
                            let z_plus_rd = Zeroizing::new(add_mod(&z_m, &rd_m, &N_LIMBS));
                            let s_m = self
                                .casper
                                .mont_mul_4(&k_inv_m, &z_plus_rd, &N_LIMBS, N_N0_PRIME)?;
                            let s = self
                                .casper
                                .mont_mul_4(&s_m, &ONE_LIMBS, &N_LIMBS, N_N0_PRIME)?;

                            if !is_zero(&s) {
                                let mut sig = Zeroizing::new([0u8; 64]);
                                limbs_to_be32(&r, &mut sig[..32]);
                                limbs_to_be32(&s, &mut sig[32..]);
                                // Verify the produced signature before returning it.
                                match Verify::<EcdsaP256>::verify(
                                    self.casper,
                                    input,
                                    &key.public,
                                    &sig,
                                ) {
                                    Ok(()) => {
                                        *signature = *sig;
                                        return Ok(());
                                    }
                                    Err(VerifyError::Machine(e)) => return Err(e),
                                    Err(VerifyError::Invalid) => return Err(ErrorKind::Backend),
                                }
                            }
                        }
                    }
                }
                nonces.advance(self.hashcrypt)?;
            }
            Err(ErrorKind::Backend)
        })();

        self.casper.scrub_ram();
        if result.is_err() {
            signature.zeroize();
        }
        result
    }
}

impl KxParams<P256> for Lpc55Casper {
    type Secret = P256Scalar;
}

impl KeyExchange<P256> for Lpc55Casper {
    fn generate(
        &mut self,
        entropy: &[u8; 32],
        public: &mut [u8; 64],
    ) -> Result<Secret<P256, Self::Secret>, ErrorKind> {
        public.fill(0);
        if self.is_poisoned() {
            return Err(ErrorKind::Poisoned);
        }
        let scalar = Zeroizing::new(be32_to_limbs(entropy));
        if !scalar_in_range(&scalar) {
            return Err(ErrorKind::InvalidInput);
        }

        let result = (|| {
            let base = Point::generator(self)?;
            let point = scalar_mul(self, &scalar, &base)?;
            let (x, y) = point.to_affine(self)?.ok_or(ErrorKind::Backend)?;
            limbs_to_be32(&x, &mut public[..32]);
            limbs_to_be32(&y, &mut public[32..]);
            Ok(())
        })();

        self.scrub_ram();
        if let Err(err) = result {
            public.zeroize();
            return Err(err);
        }
        Ok(Secret::new(P256Scalar(Zeroizing::new(*entropy))))
    }

    fn agree(
        &mut self,
        secret: Secret<P256, Self::Secret>,
        peer: &[u8; 64],
        shared: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        shared.fill(0);
        if self.is_poisoned() {
            return Err(ErrorKind::Poisoned);
        }
        let peer_x = be32_to_limbs(&peer[..32]);
        let peer_y = be32_to_limbs(&peer[32..]);
        if !less_than(&peer_x, &P_LIMBS) || !less_than(&peer_y, &P_LIMBS) {
            return Err(ErrorKind::InvalidInput);
        }

        let scalar = Zeroizing::new(be32_to_limbs(&secret.as_inner().0[..]));
        if !scalar_in_range(&scalar) {
            return Err(ErrorKind::InvalidInput);
        }

        let result = (|| {
            let peer_pt = match Point::from_affine_checked(self, &peer_x, &peer_y)? {
                Some(pt) => pt,
                None => return Err(ErrorKind::InvalidInput),
            };
            let mut prod = Zeroizing::new(scalar_mul(self, &scalar, &peer_pt)?);
            let Some((mut x, mut y)) = prod.to_affine(self)? else {
                prod.zeroize();
                return Err(ErrorKind::InvalidInput);
            };
            prod.zeroize();
            y.zeroize();
            let mut out = Zeroizing::new([0u8; 32]);
            limbs_to_be32(&x, &mut out[..]);
            x.zeroize();
            if bool::from(out.ct_eq(&[0u8; 32])) {
                return Err(ErrorKind::InvalidInput);
            }
            *shared = *out;
            Ok(())
        })();

        self.scrub_ram();
        if result.is_err() {
            shared.zeroize();
        }
        result
    }
}

impl Verify<EcdsaP256> for Lpc55Casper {
    fn verify(
        &mut self,
        input: &[u8; 32],
        public_key: &[u8; 64],
        signature: &[u8; 64],
    ) -> Result<(), VerifyError<ErrorKind>> {
        if self.is_poisoned() {
            return Err(VerifyError::Machine(ErrorKind::Poisoned));
        }
        let qx = be32_to_limbs(&public_key[..32]);
        let qy = be32_to_limbs(&public_key[32..]);
        let r = be32_to_limbs(&signature[..32]);
        let s = be32_to_limbs(&signature[32..]);

        if !less_than(&qx, &P_LIMBS)
            || !less_than(&qy, &P_LIMBS)
            || !scalar_in_range(&r)
            || !scalar_in_range(&s)
        {
            return Err(VerifyError::Invalid);
        }

        let result = (|| {
            let q =
                match Point::from_affine_checked(self, &qx, &qy).map_err(VerifyError::Machine)? {
                    Some(pt) => pt,
                    None => return Err(VerifyError::Invalid),
                };

            let z = reduce_mod_n(&be32_to_limbs(input));
            let s_m = self
                .mont_mul_4(&s, &N_R2, &N_LIMBS, N_N0_PRIME)
                .map_err(VerifyError::Machine)?;
            let s_inv_m = mont_pow(self, &s_m, &N_MINUS_2, &N_LIMBS, N_N0_PRIME, &N_R)
                .map_err(VerifyError::Machine)?;

            let z_m = self
                .mont_mul_4(&z, &N_R2, &N_LIMBS, N_N0_PRIME)
                .map_err(VerifyError::Machine)?;
            let r_m = self
                .mont_mul_4(&r, &N_R2, &N_LIMBS, N_N0_PRIME)
                .map_err(VerifyError::Machine)?;

            let u1_m = self
                .mont_mul_4(&z_m, &s_inv_m, &N_LIMBS, N_N0_PRIME)
                .map_err(VerifyError::Machine)?;
            let u2_m = self
                .mont_mul_4(&r_m, &s_inv_m, &N_LIMBS, N_N0_PRIME)
                .map_err(VerifyError::Machine)?;

            let u1 = self
                .mont_mul_4(&u1_m, &ONE_LIMBS, &N_LIMBS, N_N0_PRIME)
                .map_err(VerifyError::Machine)?;
            let u2 = self
                .mont_mul_4(&u2_m, &ONE_LIMBS, &N_LIMBS, N_N0_PRIME)
                .map_err(VerifyError::Machine)?;

            let g = Point::generator(self).map_err(VerifyError::Machine)?;
            let p1 = scalar_mul(self, &u1, &g).map_err(VerifyError::Machine)?;
            let p2 = scalar_mul(self, &u2, &q).map_err(VerifyError::Machine)?;
            let sum = point_add(self, &p1, &p2).map_err(VerifyError::Machine)?;

            let Some((rx, _)) = sum.to_affine(self).map_err(VerifyError::Machine)? else {
                return Err(VerifyError::Invalid);
            };
            let v = reduce_mod_n(&rx);
            if limbs_ct_eq(&v, &r) {
                Ok(())
            } else {
                Err(VerifyError::Invalid)
            }
        })();

        self.scrub_ram();
        result
    }
}

/// Homogeneous projective point `(X : Y : Z)` in Montgomery form mod `p`.
/// Point at infinity is `(0 : R : 0)`.
struct Point {
    x: Limbs,
    y: Limbs,
    z: Limbs,
}

impl Zeroize for Point {
    fn zeroize(&mut self) {
        self.x.zeroize();
        self.y.zeroize();
        self.z.zeroize();
    }
}

impl Point {
    const IDENTITY: Self = Self {
        x: [0; 4],
        y: P_R,
        z: [0; 4],
    };

    fn generator(casper: &mut Lpc55Casper) -> Result<Self, ErrorKind> {
        let x = casper.mont_mul_4(&GX_LIMBS, &P_R2, &P_LIMBS, P_N0_PRIME)?;
        let y = casper.mont_mul_4(&GY_LIMBS, &P_R2, &P_LIMBS, P_N0_PRIME)?;
        Ok(Self { x, y, z: P_R })
    }

    /// Validate `y^2 == x^3 - 3x + b (mod p)` and return the projective point
    /// in Montgomery form, or `Ok(None)` if not on the curve.
    fn from_affine_checked(
        casper: &mut Lpc55Casper,
        x_raw: &Limbs,
        y_raw: &Limbs,
    ) -> Result<Option<Self>, ErrorKind> {
        let x = casper.mont_mul_4(x_raw, &P_R2, &P_LIMBS, P_N0_PRIME)?;
        let y = casper.mont_mul_4(y_raw, &P_R2, &P_LIMBS, P_N0_PRIME)?;

        let y2 = fp_mul(casper, &y, &y)?;
        let x2 = fp_mul(casper, &x, &x)?;
        let x3 = fp_mul(casper, &x2, &x)?;
        let three_x = fp_add(&fp_add(&x, &x), &x);
        let rhs = fp_add(&fp_sub(&x3, &three_x), &B_MONT);

        if limbs_ct_eq(&y2, &rhs) {
            Ok(Some(Self { x, y, z: P_R }))
        } else {
            Ok(None)
        }
    }

    /// Convert to standard (non-Montgomery) affine `(x, y)`, or `Ok(None)` if
    /// `self` is the point at infinity (`Z == 0`).
    fn to_affine(&self, casper: &mut Lpc55Casper) -> Result<Option<(Limbs, Limbs)>, ErrorKind> {
        if is_zero(&self.z) {
            return Ok(None);
        }
        let z_inv = Zeroizing::new(mont_pow(
            casper, &self.z, &P_MINUS_2, &P_LIMBS, P_N0_PRIME, &P_R,
        )?);
        let x_m = Zeroizing::new(fp_mul(casper, &self.x, &z_inv)?);
        let y_m = Zeroizing::new(fp_mul(casper, &self.y, &z_inv)?);
        let x = casper.mont_mul_4(&x_m, &ONE_LIMBS, &P_LIMBS, P_N0_PRIME)?;
        let y = casper.mont_mul_4(&y_m, &ONE_LIMBS, &P_LIMBS, P_N0_PRIME)?;
        Ok(Some((x, y)))
    }

    fn conditional_select(a: &Self, b: &Self, choice: Choice) -> Self {
        let mut x = [0u64; 4];
        let mut y = [0u64; 4];
        let mut z = [0u64; 4];
        for i in 0..4 {
            x[i] = u64::conditional_select(&a.x[i], &b.x[i], choice);
            y[i] = u64::conditional_select(&a.y[i], &b.y[i], choice);
            z[i] = u64::conditional_select(&a.z[i], &b.z[i], choice);
        }
        Self { x, y, z }
    }
}

/// Complete projective point addition for short Weierstrass curves with `a = -3`.
fn point_add(casper: &mut Lpc55Casper, p: &Point, q: &Point) -> Result<Point, ErrorKind> {
    let b = B_MONT;

    let t0 = fp_mul(casper, &p.x, &q.x)?;
    let t1 = fp_mul(casper, &p.y, &q.y)?;
    let t2 = fp_mul(casper, &p.z, &q.z)?;
    let t3 = fp_add(&p.x, &p.y);
    let t4 = fp_add(&q.x, &q.y);
    let t3 = fp_mul(casper, &t3, &t4)?;
    let t4 = fp_add(&t0, &t1);
    let t3 = fp_sub(&t3, &t4);
    let t4 = fp_add(&p.y, &p.z);
    let x3 = fp_add(&q.y, &q.z);
    let t4 = fp_mul(casper, &t4, &x3)?;
    let x3 = fp_add(&t1, &t2);
    let t4 = fp_sub(&t4, &x3);
    let x3 = fp_add(&p.x, &p.z);
    let y3 = fp_add(&q.x, &q.z);
    let x3 = fp_mul(casper, &x3, &y3)?;
    let y3 = fp_add(&t0, &t2);
    let y3 = fp_sub(&x3, &y3);
    let z3 = fp_mul(casper, &b, &t2)?;
    let x3 = fp_sub(&y3, &z3);
    let z3 = fp_add(&x3, &x3);
    let x3 = fp_add(&x3, &z3);
    let z3 = fp_sub(&t1, &x3);
    let x3 = fp_add(&t1, &x3);
    let y3 = fp_mul(casper, &b, &y3)?;
    let t1 = fp_add(&t2, &t2);
    let t2 = fp_add(&t1, &t2);
    let y3 = fp_sub(&y3, &t2);
    let y3 = fp_sub(&y3, &t0);
    let t1 = fp_add(&y3, &y3);
    let y3 = fp_add(&t1, &y3);
    let t1 = fp_add(&t0, &t0);
    let t0 = fp_add(&t1, &t0);
    let t0 = fp_sub(&t0, &t2);
    let t1 = fp_mul(casper, &t4, &y3)?;
    let t2 = fp_mul(casper, &t0, &y3)?;
    let y3 = fp_mul(casper, &x3, &z3)?;
    let y3 = fp_add(&y3, &t2);
    let x3 = fp_mul(casper, &t3, &x3)?;
    let x3 = fp_sub(&x3, &t1);
    let z3 = fp_mul(casper, &t4, &z3)?;
    let t1 = fp_mul(casper, &t3, &t0)?;
    let z3 = fp_add(&z3, &t1);

    Ok(Point {
        x: x3,
        y: y3,
        z: z3,
    })
}

/// Complete projective point doubling for `a = -3`.
fn point_double(casper: &mut Lpc55Casper, p: &Point) -> Result<Point, ErrorKind> {
    let b = B_MONT;

    let t0 = fp_mul(casper, &p.x, &p.x)?;
    let t1 = fp_mul(casper, &p.y, &p.y)?;
    let t2 = fp_mul(casper, &p.z, &p.z)?;
    let t3 = fp_mul(casper, &p.x, &p.y)?;
    let t3 = fp_add(&t3, &t3);
    let z3 = fp_mul(casper, &p.x, &p.z)?;
    let z3 = fp_add(&z3, &z3);
    let y3 = fp_mul(casper, &b, &t2)?;
    let y3 = fp_sub(&y3, &z3);
    let x3 = fp_add(&y3, &y3);
    let y3 = fp_add(&x3, &y3);
    let x3 = fp_sub(&t1, &y3);
    let y3 = fp_add(&t1, &y3);
    let y3 = fp_mul(casper, &x3, &y3)?;
    let x3 = fp_mul(casper, &x3, &t3)?;
    let t3 = fp_add(&t2, &t2);
    let t2 = fp_add(&t2, &t3);
    let z3 = fp_mul(casper, &b, &z3)?;
    let z3 = fp_sub(&z3, &t2);
    let z3 = fp_sub(&z3, &t0);
    let t3 = fp_add(&z3, &z3);
    let z3 = fp_add(&z3, &t3);
    let t3 = fp_add(&t0, &t0);
    let t0 = fp_add(&t3, &t0);
    let t0 = fp_sub(&t0, &t2);
    let t0 = fp_mul(casper, &t0, &z3)?;
    let y3 = fp_add(&y3, &t0);
    let t0 = fp_mul(casper, &p.y, &p.z)?;
    let t0 = fp_add(&t0, &t0);
    let z3 = fp_mul(casper, &t0, &z3)?;
    let x3 = fp_sub(&x3, &z3);
    let z3 = fp_mul(casper, &t0, &t1)?;
    let z3 = fp_add(&z3, &z3);
    let z3 = fp_add(&z3, &z3);

    Ok(Point {
        x: x3,
        y: y3,
        z: z3,
    })
}

/// Constant-time 256-bit scalar multiplication using complete addition and
/// doubling.
fn scalar_mul(casper: &mut Lpc55Casper, scalar: &Limbs, base: &Point) -> Result<Point, ErrorKind> {
    let mut acc = Zeroizing::new(Point::IDENTITY);
    for limb_idx in (0..4).rev() {
        let limb = scalar[limb_idx];
        for bit in (0..64).rev() {
            let mut doubled = Zeroizing::new(point_double(casper, &acc)?);
            let mut added = Zeroizing::new(point_add(casper, &doubled, base)?);
            let select = Choice::from(((limb >> bit) & 1) as u8);
            *acc = Point::conditional_select(&doubled, &added, select);
            doubled.zeroize();
            added.zeroize();
        }
    }
    Ok(core::mem::replace(&mut *acc, Point::IDENTITY))
}

#[inline]
fn fp_mul(casper: &mut Lpc55Casper, a: &Limbs, b: &Limbs) -> Result<Limbs, ErrorKind> {
    casper.mont_mul_4(a, b, &P_LIMBS, P_N0_PRIME)
}

#[inline]
fn fp_add(a: &Limbs, b: &Limbs) -> Limbs {
    add_mod(a, b, &P_LIMBS)
}

#[inline]
fn fp_sub(a: &Limbs, b: &Limbs) -> Limbs {
    sub_mod(a, b, &P_LIMBS)
}

/// Constant-time modular exponentiation `base_m^exp mod n` in Montgomery form
/// (used for Fermat inversion with fixed exponents `p - 2` and `n - 2`).
fn mont_pow(
    casper: &mut Lpc55Casper,
    base_m: &Limbs,
    exp: &Limbs,
    modulus: &Limbs,
    n0_prime: u64,
    one_m: &Limbs,
) -> Result<Limbs, ErrorKind> {
    let mut acc = Zeroizing::new(*one_m);
    for limb_idx in (0..4).rev() {
        let limb = exp[limb_idx];
        for bit in (0..64).rev() {
            *acc = casper.mont_mul_4(&acc, &acc, modulus, n0_prime)?;
            let prod = Zeroizing::new(casper.mont_mul_4(&acc, base_m, modulus, n0_prime)?);
            let select = Choice::from(((limb >> bit) & 1) as u8);
            for i in 0..4 {
                acc[i] = u64::conditional_select(&acc[i], &prod[i], select);
            }
        }
    }
    Ok(*acc)
}

fn add_mod(a: &Limbs, b: &Limbs, m: &Limbs) -> Limbs {
    let mut sum = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        sum[i] = s2;
        carry = u64::from(c1) | u64::from(c2);
    }
    let mut diff = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = sum[i].overflowing_sub(m[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u64::from(b1) | u64::from(b2);
    }
    let sub = !carry.ct_eq(&0) | borrow.ct_eq(&0);
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = u64::conditional_select(&sum[i], &diff[i], sub);
    }
    out
}

fn sub_mod(a: &Limbs, b: &Limbs, m: &Limbs) -> Limbs {
    let mut diff = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u64::from(b1) | u64::from(b2);
    }
    let mut added = [0u64; 4];
    let mut carry = 0u64;
    for i in 0..4 {
        let (s1, c1) = diff[i].overflowing_add(m[i]);
        let (s2, c2) = s1.overflowing_add(carry);
        added[i] = s2;
        carry = u64::from(c1) | u64::from(c2);
    }
    let fix = Choice::from(borrow as u8);
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = u64::conditional_select(&diff[i], &added[i], fix);
    }
    out
}

fn reduce_mod_n(x: &Limbs) -> Limbs {
    let mut diff = [0u64; 4];
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = x[i].overflowing_sub(N_LIMBS[i]);
        let (d2, b2) = d1.overflowing_sub(borrow);
        diff[i] = d2;
        borrow = u64::from(b1) | u64::from(b2);
    }
    let sub = borrow.ct_eq(&0);
    let mut out = [0u64; 4];
    for i in 0..4 {
        out[i] = u64::conditional_select(&x[i], &diff[i], sub);
    }
    out
}

fn less_than(a: &Limbs, b: &Limbs) -> bool {
    let mut borrow = 0u64;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (_, b2) = d1.overflowing_sub(borrow);
        borrow = u64::from(b1) | u64::from(b2);
    }
    bool::from(Choice::from(borrow as u8))
}

fn is_zero(a: &Limbs) -> bool {
    let or = a[0] | a[1] | a[2] | a[3];
    bool::from(or.ct_eq(&0))
}

fn limbs_ct_eq(a: &Limbs, b: &Limbs) -> bool {
    let diff = (a[0] ^ b[0]) | (a[1] ^ b[1]) | (a[2] ^ b[2]) | (a[3] ^ b[3]);
    bool::from(diff.ct_eq(&0))
}

fn scalar_in_range(s: &Limbs) -> bool {
    let nonzero = !Choice::from(u8::from(is_zero(s)));
    let below = Choice::from(u8::from(less_than(s, &N_LIMBS)));
    bool::from(nonzero & below)
}

fn be32_to_limbs(bytes: &[u8]) -> Limbs {
    debug_assert_eq!(bytes.len(), 32);
    [
        u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
        u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
    ]
}

fn limbs_to_be32(limbs: &Limbs, out: &mut [u8]) {
    out[0..8].copy_from_slice(&limbs[3].to_be_bytes());
    out[8..16].copy_from_slice(&limbs[2].to_be_bytes());
    out[16..24].copy_from_slice(&limbs[1].to_be_bytes());
    out[24..32].copy_from_slice(&limbs[0].to_be_bytes());
}

const fn pow2_mod(m: &Limbs, exp: usize) -> Limbs {
    let mut a = [1u64, 0, 0, 0];
    let mut step = 0;
    while step < exp {
        let mut carry = 0u64;
        let mut i = 0;
        while i < 4 {
            let next = a[i] >> 63;
            a[i] = (a[i] << 1) | carry;
            carry = next;
            i += 1;
        }
        let mut diff = [0u64; 4];
        let mut borrow = 0u64;
        let mut j = 0;
        while j < 4 {
            let (d1, b1) = a[j].overflowing_sub(m[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = if b1 || b2 { 1 } else { 0 };
            j += 1;
        }
        if carry != 0 || borrow == 0 {
            a = diff;
        }
        step += 1;
    }
    a
}

/// RFC 6979 §3.2 HMAC-DRBG state with §3.6 hedge entropy.
struct NonceGenerator {
    k: Zeroizing<[u8; 32]>,
    v: Zeroizing<[u8; 32]>,
}

impl NonceGenerator {
    fn new(
        hashcrypt: &mut Lpc55Hashcrypt,
        scalar: &[u8; 32],
        digest: &[u8; 32],
        entropy: &[u8; 32],
    ) -> Result<Self, ErrorKind> {
        let mut state = Self {
            k: Zeroizing::new([0; 32]),
            v: Zeroizing::new([1; 32]),
        };
        let mut next = Zeroizing::new([0; 32]);
        for separator in [0u8, 1u8] {
            hashcrypt.hmac_sha256(
                &state.k[..],
                &[&state.v[..], &[separator], scalar, digest, entropy],
                &mut next,
            )?;
            state.k.copy_from_slice(&next[..]);
            hashcrypt.hmac_sha256(&state.k[..], &[&state.v[..]], &mut next)?;
            state.v.copy_from_slice(&next[..]);
        }
        Ok(state)
    }

    fn candidate(
        &mut self,
        hashcrypt: &mut Lpc55Hashcrypt,
    ) -> Result<Zeroizing<[u8; 32]>, ErrorKind> {
        let mut next = Zeroizing::new([0; 32]);
        hashcrypt.hmac_sha256(&self.k[..], &[&self.v[..]], &mut next)?;
        self.v.copy_from_slice(&next[..]);
        Ok(next)
    }

    fn advance(&mut self, hashcrypt: &mut Lpc55Hashcrypt) -> Result<(), ErrorKind> {
        let mut next = Zeroizing::new([0; 32]);
        hashcrypt.hmac_sha256(&self.k[..], &[&self.v[..], &[0]], &mut next)?;
        self.k.copy_from_slice(&next[..]);
        hashcrypt.hmac_sha256(&self.k[..], &[&self.v[..]], &mut next)?;
        self.v.copy_from_slice(&next[..]);
        Ok(())
    }
}
