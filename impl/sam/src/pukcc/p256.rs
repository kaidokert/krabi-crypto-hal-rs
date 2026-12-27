//! P-256 services for the `krabi-crypto-hal` machines: point validation and
//! signing, beside the parent's verification and point multiplication.

use atsamd_hal::pukcc::{Pukcc, PukclReturnCode, PukclReturnCodeWarning, c_abi};

#[cfg(feature = "sign")]
use super::read_reversed;
use super::{
    CRYPTO_RAM, CRYPTO_RAM_END, Error, REDMOD_SETUP, call, check, hardware, hex32, less_than, near,
    scalar_in_range, self_test, write_reversed_padded, zero,
};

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
pub(crate) fn p256_point_valid(pukcc: &Pukcc, point: &[u8; 64]) -> Result<bool, Error> {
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
            reduction_constant(pukcc, MODULUS, CONSTANT, POINT, WORKSPACE)?;
            write_reversed_padded(POINT, &point[..LEN], 4);
            write_reversed_padded(POINT_Y, &point[LEN..], 4);
            zero(POINT_Z, LEN + 4);
            unsafe { (POINT_Z as *mut u8).write_volatile(1) };
            write_reversed_padded(CURVE_A, &P256_A, 4);
            write_reversed_padded(CURVE_B, &P256_B, 4);
            zero(WORKSPACE, CRYPTO_RAM_END - WORKSPACE);
            let status = call(
                0,
                c_abi::ZpEcPointIsOnCurve {
                    nu1ModBase: near(MODULUS),
                    nu1CnsBase: near(CONSTANT),
                    u2ModLength: LEN as u16,
                    nu1AParam: near(CURVE_A),
                    nu1BParam: near(CURVE_B),
                    nu1PointBase: near(POINT),
                    nu1Workspace: near(WORKSPACE),
                    ..Default::default()
                },
            );
            match status {
                PukclReturnCode::Ok => Ok(true),
                PukclReturnCode::Warning(PukclReturnCodeWarning::PointIsNotOnCurve) => Ok(false),
                status => Err(hardware(status)),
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
    pukcc: &Pukcc,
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
            reduction_constant(pukcc, MODULUS, CONSTANT, ORDER, ORDER + 68)?;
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

            let status = call(
                0,
                c_abi::ZpEcDsaGenerateFast {
                    nu1PointABase: near(POINT_A),
                    nu1OrderPointBase: near(ORDER),
                    nu1ModBase: near(MODULUS),
                    nu1CnsBase: near(CONSTANT),
                    nu1PrivateKey: near(PRIVATE_KEY),
                    nu1ScalarNumber: near(NONCE),
                    nu1ABase: near(CURVE_A),
                    nu1HashBase: near(HASH),
                    nu1Workspace: near(WORKSPACE),
                    u2ModLength: LEN as u16,
                    u2ScalarLength: LEN as u16,
                    ..Default::default()
                },
            );
            match status {
                PukclReturnCode::Ok => {}
                PukclReturnCode::Warning(PukclReturnCodeWarning::WrongSelectnumber) => {
                    return Ok(false);
                }
                status => return Err(hardware(status)),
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
    pukcc: &Pukcc,
    modulus: usize,
    constant: usize,
    scratch: usize,
    workspace: usize,
) -> Result<(), Error> {
    const LEN: usize = 32;
    self_test(pukcc)?;
    write_reversed_padded(modulus, &P256_P, 4);
    zero(constant, LEN + 12);
    zero(scratch, 68);
    zero(workspace, 2 * LEN + 8);
    check(call(
        REDMOD_SETUP,
        c_abi::RedMod {
            nu1ModBase: near(modulus),
            nu1CnsBase: near(constant),
            u2ModLength: LEN as u16,
            nu1RBase: near(scratch),
            nu1XBase: near(workspace),
            ..Default::default()
        },
    ))
}

#[cfg(feature = "sign")]
pub(crate) fn less_than_order(value: &[u8; 32]) -> bool {
    less_than(value, &P256_N)
}

/// Whether `value` is a P-256 scalar in [1, n-1].
pub(crate) fn p256_scalar_valid(value: &[u8; 32]) -> bool {
    scalar_in_range(value, &P256_N)
}
