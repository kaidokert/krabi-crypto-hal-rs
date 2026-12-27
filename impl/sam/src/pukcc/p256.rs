//! P-256 services for the `krabi-crypto-hal` machines: point validation and
//! signing, beside the parent's verification and point multiplication.

use super::{
    CRYPTO_RAM, CRYPTO_RAM_END, Error, POINT_IS_NOT_ON_CURVE, REDMOD_SERVICE, RedModParameters,
    ZP_EC_POINT_IS_ON_CURVE_SERVICE, ZpEcPointIsOnCurveParameters, call, header, hex32, less_than,
    near, scalar_in_range, self_test_inner, write_reversed_padded, zero,
};
#[cfg(feature = "sign")]
use super::{Header, Service, WRONG_SELECT_NUMBER, read_reversed};

#[cfg(feature = "sign")]
const ZP_ECDSA_GENERATE_ENTRY: usize = 0x0200_0029;
#[cfg(feature = "sign")]
const ZP_ECDSA_GENERATE_SERVICE: u8 = 0x53;

#[cfg(feature = "sign")]
#[repr(C)]
struct ZpEcdsaGenerateParameters {
    header: Header,
    point_a_base: u16,
    order_base: u16,
    modulus_base: u16,
    constant_base: u16,
    private_key_base: u16,
    scalar_base: u16,
    curve_a_base: u16,
    hash_base: u16,
    workspace_base: u16,
    modulus_len: u16,
    scalar_len: u16,
    padding: u16,
}

#[cfg(feature = "sign")]
const _: () = assert!(core::mem::size_of::<ZpEcdsaGenerateParameters>() == 40);

#[cfg(feature = "sign")]
unsafe impl Service for ZpEcdsaGenerateParameters {
    const ENTRY: usize = ZP_ECDSA_GENERATE_ENTRY;
}

const P256_P: [u8; 32] = hex32(b"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
const P256_A: [u8; 32] = hex32(b"ffffffff00000001000000000000000000000000fffffffffffffffffffffffc");
const P256_B: [u8; 32] = hex32(b"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
pub(crate) const P256_N: [u8; 32] =
    hex32(b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
#[cfg(feature = "sign")]
const P256_GX: [u8; 32] =
    hex32(b"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
#[cfg(feature = "sign")]
const P256_GY: [u8; 32] =
    hex32(b"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");

/// Whether `x || y` is a point on P-256 with both coordinates below p. A
/// PUKCC failure is an error, not an answer.
pub(crate) fn p256_point_valid(point: &[u8; 64]) -> Result<bool, Error> {
    if !less_than(&point[..32], &P256_P) || !less_than(&point[32..], &P256_P) {
        return Ok(false);
    }
    cortex_m::interrupt::free(|_| {
        const LEN: usize = 32;
        const MODULUS: usize = CRYPTO_RAM;
        const CONSTANT: usize = MODULUS + LEN + 4;
        const POINT: usize = CONSTANT + LEN + 12;
        const POINT_Y: usize = POINT + LEN + 4;
        const POINT_Z: usize = POINT_Y + LEN + 4;
        const CURVE_A: usize = POINT_Z + LEN + 4;
        const CURVE_B: usize = CURVE_A + LEN + 4;
        const WORKSPACE: usize = CURVE_B + LEN + 4;

        let result = (|| {
            reduction_constant(MODULUS, CONSTANT, POINT, WORKSPACE)?;
            write_reversed_padded(POINT, &point[..LEN], 4);
            write_reversed_padded(POINT_Y, &point[LEN..], 4);
            zero(POINT_Z, LEN + 4);
            unsafe { (POINT_Z as *mut u8).write_volatile(1) };
            write_reversed_padded(CURVE_A, &P256_A, 4);
            write_reversed_padded(CURVE_B, &P256_B, 4);
            zero(WORKSPACE, CRYPTO_RAM_END - WORKSPACE);
            let mut check = ZpEcPointIsOnCurveParameters {
                header: header(ZP_EC_POINT_IS_ON_CURVE_SERVICE, 0),
                modulus_base: near(MODULUS),
                constant_base: near(CONSTANT),
                modulus_len: LEN as u16,
                curve_a_base: near(CURVE_A),
                curve_b_base: near(CURVE_B),
                point_base: near(POINT),
                workspace_base: near(WORKSPACE),
                padding_0: 0,
                padding_1: 0,
            };
            call(&mut check);
            match check.header.status {
                0 => Ok(true),
                POINT_IS_NOT_ON_CURVE => Ok(false),
                status => Err(Error::Hardware(status)),
            }
        })();
        zero(CRYPTO_RAM, CRYPTO_RAM_END - CRYPTO_RAM);
        result
    })
}

#[cfg(feature = "sign")]
/// Sign a P-256 digest with the nonce `k`, writing `r || s`.
///
/// The ROM provides only the unprotected `ZpEcDsaGenerateFast`: its timing
/// and power follow the bits of `k`.
///
/// `scalar` and `k` must lie in [1, n-1] and `digest` must be below n; the
/// caller checks both. Returns `Ok(false)` with `signature` zeroed when the
/// ROM rejects `k` (`PUKCL_WRONG_SELECT_NUMBER`); a zero r or s is returned
/// as written. The caller treats either as a rejected nonce. Crypto RAM is
/// cleared afterwards.
pub(crate) fn ecdsa_p256_sign(
    scalar: &[u8; 32],
    digest: &[u8; 32],
    k: &[u8; 32],
    signature: &mut [u8; 64],
) -> Result<bool, Error> {
    cortex_m::interrupt::free(|_| {
        const LEN: usize = 32;
        const MODULUS: usize = CRYPTO_RAM;
        const CONSTANT: usize = MODULUS + LEN + 4;
        const ORDER: usize = CONSTANT + LEN + 12;
        const POINT_A: usize = ORDER + LEN + 12;
        const POINT_A_Y: usize = POINT_A + LEN + 4;
        const POINT_A_Z: usize = POINT_A_Y + LEN + 4;
        const PRIVATE_KEY: usize = POINT_A_Z + LEN + 4;
        const NONCE: usize = PRIVATE_KEY + LEN + 4;
        const CURVE_A: usize = NONCE + LEN + 4;
        const HASH: usize = CURVE_A + LEN + 4;
        const WORKSPACE: usize = HASH + LEN + 4;

        let result = (|| {
            reduction_constant(MODULUS, CONSTANT, ORDER, ORDER + 68)?;
            // RedMod used this area as scratch: clear all of it.
            write_reversed_padded(ORDER, &P256_N, 12);
            write_reversed_padded(POINT_A, &P256_GX, 4);
            write_reversed_padded(POINT_A_Y, &P256_GY, 4);
            zero(POINT_A_Z, LEN + 4);
            unsafe { (POINT_A_Z as *mut u8).write_volatile(1) };
            write_reversed_padded(PRIVATE_KEY, scalar, 4);
            write_reversed_padded(NONCE, k, 4);
            write_reversed_padded(CURVE_A, &P256_A, 4);
            write_reversed_padded(HASH, digest, 4);
            zero(WORKSPACE, CRYPTO_RAM_END - WORKSPACE);

            let mut generate = ZpEcdsaGenerateParameters {
                header: header(ZP_ECDSA_GENERATE_SERVICE, 0),
                point_a_base: near(POINT_A),
                order_base: near(ORDER),
                modulus_base: near(MODULUS),
                constant_base: near(CONSTANT),
                private_key_base: near(PRIVATE_KEY),
                scalar_base: near(NONCE),
                curve_a_base: near(CURVE_A),
                hash_base: near(HASH),
                workspace_base: near(WORKSPACE),
                modulus_len: LEN as u16,
                scalar_len: LEN as u16,
                padding: 0,
            };
            call(&mut generate);
            match generate.header.status {
                0 => {}
                WRONG_SELECT_NUMBER => return Ok(false),
                status => return Err(Error::Hardware(status)),
            }
            read_reversed(POINT_A, &mut signature[..LEN]);
            read_reversed(POINT_A_Y, &mut signature[LEN..]);
            Ok(true)
        })();
        zero(CRYPTO_RAM, CRYPTO_RAM_END - CRYPTO_RAM);
        if result != Ok(true) {
            signature.fill(0);
        }
        result
    })
}

/// Self-test, then place p and its reduction constant at `modulus` and
/// `constant`, using `scratch` and `workspace` as RedMod's work areas.
fn reduction_constant(
    modulus: usize,
    constant: usize,
    scratch: usize,
    workspace: usize,
) -> Result<(), Error> {
    const LEN: usize = 32;
    let self_test = self_test_inner();
    if !self_test.passed() {
        return Err(Error::Hardware(self_test.status));
    }
    write_reversed_padded(modulus, &P256_P, 4);
    zero(constant, LEN + 12);
    zero(scratch, 68);
    zero(workspace, 2 * LEN + 8);
    let mut reduction = RedModParameters {
        header: header(REDMOD_SERVICE, 0x0100),
        modulus_base: near(modulus),
        constant_base: near(constant),
        modulus_len: LEN as u16,
        result_base: near(scratch),
        padding_0: 0,
        padding_1: 0,
        workspace_base: near(workspace),
    };
    call(&mut reduction);
    if reduction.header.status != 0 {
        return Err(Error::Hardware(reduction.header.status));
    }
    Ok(())
}

#[cfg(feature = "sign")]
pub(crate) fn less_than_order(value: &[u8; 32]) -> bool {
    less_than(value, &P256_N)
}

/// Whether `value` is a P-256 scalar in [1, n-1].
pub(crate) fn p256_scalar_valid(value: &[u8; 32]) -> bool {
    scalar_in_range(value, &P256_N)
}
