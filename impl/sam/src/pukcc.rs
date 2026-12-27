//! Minimal bindings to the SAM D5x/E5x PUKCL ROM services.
//!
//! Service numbers, ROM entry points, parameter blocks and status codes come
//! from `atsamd_hal::pukcc::c_abi`; this module places the operands in Crypto
//! RAM and checks the results.

use atsamd_hal::pukcc::c_abi::{self, PukclHeader, Service};
use atsamd_hal::pukcc::{
    ExpModMode, ExpModWindowSize, Pukcc, PukclReturnCode, PukclReturnCodeSevere,
    PukclReturnCodeWarning,
};

const CRYPTO_RAM: usize = 0x0201_1000;
const CRYPTO_RAM_END: usize = CRYPTO_RAM + 0x1000;
/// RedMod: compute the reduction constant only (`PUKCL_REDMOD_SETUP`).
const REDMOD_SETUP: u16 = 0x0100;
/// ExpMod: the exponent is in Crypto RAM (`PUKCL_EXPMOD_EXPINPUKCCRAM`).
const EXPMOD_EXPONENT_IN_CRYPTO_RAM: u16 = 0x0002;

pub(crate) mod p256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidModulus,
    InvalidOperand,
    OutputSize,
    /// The ROM self-test failed: wrong library version, checksum or status.
    SelfTest,
    /// A ROM service returned this `PUKCL` status.
    Hardware(u16),
}

/// The block the ROM reads: the common header, then service `P`'s own
/// parameters at the offset `c_abi::PukclParams` gives its union.
#[repr(C)]
struct Call<P> {
    header: PukclHeader,
    params: P,
}

/// Run ROM service `P` with the header option `option` and return its status.
fn call<P: Service>(option: u16, params: P) -> PukclReturnCode {
    let mut call = Call {
        header: PukclHeader {
            u1Service: P::SERVICE_NUM,
            u2Option: option,
            u2Status: PukclReturnCode::Severe(PukclReturnCodeSevere::ComputationNotStarted).into(),
            ..Default::default()
        },
        params,
    };
    type Entry<P> = unsafe extern "C" fn(*mut Call<P>);
    // SAFETY: `Service` ties `P` to its ROM entry point, and `Call<P>` has the
    // layout of `PukclParams` holding `P`. The service reads and writes only
    // the block and Crypto RAM, and returns before this does.
    unsafe {
        let service: Entry<P> = core::mem::transmute(P::FUNCTION_ADDRESS);
        service(&mut call);
    }
    call.header.u2Status.into()
}

/// `Ok` for a `PUKCL_OK` status, otherwise the raw status as an error.
fn check(status: PukclReturnCode) -> Result<(), Error> {
    match status {
        PukclReturnCode::Ok => Ok(()),
        status => Err(hardware(status)),
    }
}

fn hardware(status: PukclReturnCode) -> Error {
    Error::Hardware(c_abi::PukclReturnCode::from(status).0)
}

/// Rerun the ROM self-test, which also resets PUKCC and clears Crypto RAM.
fn self_test(pukcc: &Pukcc) -> Result<(), Error> {
    pukcc.self_test().map_err(|_| Error::SelfTest)
}

/// Compute `base^exponent mod modulus` using the PUKCC ROM.
///
/// Values are unsigned big-endian byte strings. Operands wider than the
/// modulus are reduced before invoking the ROM service, and the result is
/// left-padded to the exact modulus width. Crypto RAM is cleared afterwards,
/// and `output` is zeroed on failure.
pub fn modular_exponentiate(
    pukcc: &Pukcc,
    base: &[u8],
    exponent: &[u8],
    modulus: &[u8],
    output: &mut [u8],
) -> Result<(), Error> {
    if modulus.is_empty() || modulus.iter().all(|byte| *byte == 0) {
        return Err(Error::InvalidModulus);
    }
    if output.len() != modulus.len() {
        return Err(Error::OutputSize);
    }
    cortex_m::interrupt::free(|_| {
        normalize_base(base, modulus, output);
        let result = modular_exponentiate_inner(pukcc, output, exponent, modulus);
        if result.is_ok() {
            read_reversed(CRYPTO_RAM + aligned_len(modulus.len()) * 2 + 12, output);
        } else {
            output.fill(0);
        }
        zero(CRYPTO_RAM, CRYPTO_RAM_END - CRYPTO_RAM);
        result
    })
}

fn normalize_base(input: &[u8], modulus: &[u8], output: &mut [u8]) {
    let significant = input
        .iter()
        .position(|byte| *byte != 0)
        .map_or(&[][..], |start| &input[start..]);
    if significant.len() < modulus.len()
        || (significant.len() == modulus.len() && less_than(significant, modulus))
    {
        output.fill(0);
        let start = output.len() - significant.len();
        output[start..].copy_from_slice(significant);
    } else {
        reduce_be(significant, modulus, output);
    }
}

fn modular_exponentiate_inner(
    pukcc: &Pukcc,
    reduced_base: &[u8],
    exponent: &[u8],
    modulus: &[u8],
) -> Result<(), Error> {
    self_test(pukcc)?;

    let len = aligned_len(modulus.len());
    let exponent_len = aligned_len(exponent.len().max(1));
    if exponent_len > 0xfc {
        return Err(Error::InvalidOperand);
    }

    let modulus_address = CRYPTO_RAM;
    let constant = modulus_address + len + 4;
    let value = constant + len + 8;
    let precomputed = value + len + 16;
    const EXPONENT: usize = CRYPTO_RAM + 0xf00;
    if precomputed + 4 * len + 64 > EXPONENT || EXPONENT + 4 + exponent_len > CRYPTO_RAM_END {
        return Err(Error::InvalidModulus);
    }

    write_reversed_padded(modulus_address, modulus, len - modulus.len() + 4);

    check(call(
        REDMOD_SETUP,
        c_abi::RedMod {
            nu1ModBase: near(modulus_address),
            nu1CnsBase: near(constant),
            u2ModLength: len as u16,
            nu1RBase: near(value),
            nu1XBase: near(precomputed),
            ..Default::default()
        },
    ))?;

    write_reversed_padded(value, reduced_base, len - reduced_base.len() + 16);
    // ExpMod requires one zero word on the low-address/LSB side. The reported
    // exponent length excludes this supplemental word.
    zero(EXPONENT, 4);
    write_reversed(EXPONENT + 4, exponent);
    zero(EXPONENT + 4 + exponent.len(), exponent_len - exponent.len());
    check(call(
        ExpModMode::Fast.get_mode_mask()
            | ExpModWindowSize::One.get_windows_size_mask()
            | EXPMOD_EXPONENT_IN_CRYPTO_RAM,
        c_abi::ExpMod {
            nu1XBase: near(value),
            nu1ModBase: near(modulus_address),
            nu1CnsBase: near(constant),
            nu1PrecompBase: near(precomputed),
            pfu1ExpBase: EXPONENT as u32,
            u2ModLength: len as u16,
            u2ExpLength: exponent_len as u16,
            ..Default::default()
        },
    ))
}

/// Verify a raw P-256 ECDSA signature through the PUKCL ROM service.
///
/// `public_key` is the uncompressed `x || y` coordinate pair, while `digest`
/// and `signature` are fixed-width big-endian `z` and `r || s` values.
pub fn ecdsa_p256_verify(
    pukcc: &Pukcc,
    public_key: &[u8; 64],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> Result<bool, Error> {
    cortex_m::interrupt::free(|_| ecdsa_p256_verify_inner(pukcc, public_key, digest, signature))
}

fn ecdsa_p256_verify_inner(
    pukcc: &Pukcc,
    public_key: &[u8; 64],
    digest: &[u8; 32],
    signature: &[u8; 64],
) -> Result<bool, Error> {
    const N: [u8; 32] = hex32(b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    if !scalar_in_range(&signature[..32], &N) || !scalar_in_range(&signature[32..], &N) {
        return Ok(false);
    }
    const LEN: usize = 32;
    const MODULUS: usize = CRYPTO_RAM;
    const CONSTANT: usize = MODULUS + LEN + 4;
    const ORDER: usize = CONSTANT + LEN + 12;
    const SIGNATURE: usize = ORDER + LEN + 12;
    const SIGNATURE_S: usize = SIGNATURE + LEN + 4;
    const HASH: usize = SIGNATURE + 2 * LEN + 8;
    const POINT_A: usize = HASH + LEN + 4;
    const POINT_A_Y: usize = POINT_A + LEN + 4;
    const POINT_A_Z: usize = POINT_A_Y + LEN + 4;
    const PUBLIC_KEY: usize = POINT_A_Z + LEN + 4;
    const PUBLIC_KEY_Y: usize = PUBLIC_KEY + LEN + 4;
    const PUBLIC_KEY_Z: usize = PUBLIC_KEY_Y + LEN + 4;
    const CURVE_A: usize = PUBLIC_KEY_Z + LEN + 4;
    const WORKSPACE: usize = CURVE_A + LEN + 4;
    const REDUCTION_R: usize = CONSTANT + LEN + 12;
    const REDUCTION_X: usize = REDUCTION_R + 68;

    const P: [u8; LEN] = hex32(b"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    const A: [u8; LEN] = hex32(b"ffffffff00000001000000000000000000000000fffffffffffffffffffffffc");
    const GX: [u8; LEN] =
        hex32(b"6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296");
    const GY: [u8; LEN] =
        hex32(b"4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");

    self_test(pukcc)?;

    write_reversed_padded(MODULUS, &P, 4);
    zero(CONSTANT, LEN + 12);
    zero(REDUCTION_R, 68);
    zero(REDUCTION_X, 2 * LEN + 8);
    check(call(
        REDMOD_SETUP,
        c_abi::RedMod {
            nu1ModBase: near(MODULUS),
            nu1CnsBase: near(CONSTANT),
            u2ModLength: LEN as u16,
            nu1RBase: near(REDUCTION_R),
            nu1XBase: near(REDUCTION_X),
            ..Default::default()
        },
    ))?;

    // RedMod used this area as scratch: clear all of it.
    write_reversed_padded(ORDER, &N, 12);
    write_reversed_padded(SIGNATURE, &signature[..LEN], 4);
    write_reversed_padded(SIGNATURE_S, &signature[LEN..], 4);
    write_reversed_padded(HASH, digest, 4);
    write_reversed_padded(POINT_A, &GX, 4);
    write_reversed_padded(POINT_A_Y, &GY, 4);
    zero(POINT_A_Z, LEN + 4);
    unsafe { (POINT_A_Z as *mut u8).write_volatile(1) };
    write_reversed_padded(PUBLIC_KEY, &public_key[..LEN], 4);
    write_reversed_padded(PUBLIC_KEY_Y, &public_key[LEN..], 4);
    zero(PUBLIC_KEY_Z, LEN + 4);
    unsafe { (PUBLIC_KEY_Z as *mut u8).write_volatile(1) };
    write_reversed_padded(CURVE_A, &A, 4);
    zero(WORKSPACE, 8 * LEN + 44);

    let status = call(
        0,
        c_abi::ZpEcDsaVerifyFast {
            nu1PointABase: near(POINT_A),
            nu1OrderPointBase: near(ORDER),
            nu1ModBase: near(MODULUS),
            nu1CnsBase: near(CONSTANT),
            nu1PointPublicKeyGen: near(PUBLIC_KEY),
            nu1PointSignature: near(SIGNATURE),
            nu1ABase: near(CURVE_A),
            nu1HashBase: near(HASH),
            nu1Workspace: near(WORKSPACE),
            u2ModLength: LEN as u16,
            u2ScalarLength: LEN as u16,
            ..Default::default()
        },
    );
    match status {
        PukclReturnCode::Ok => Ok(true),
        PukclReturnCode::Warning(PukclReturnCodeWarning::WrongSignature) => Ok(false),
        status => Err(hardware(status)),
    }
}

/// Compute a P-256 scalar multiplication through the PUKCC prime-field engine.
///
/// `point_sec1` and `output_sec1` use the uncompressed SEC1 representation.
/// The input point is checked on-curve before the secret scalar is consumed.
/// `output_sec1` is zeroed on failure.
///
/// The ROM provides only the unprotected `ZpEccMulFast`: its timing and
/// power follow the scalar's bits.
pub fn p256_scalar_mult(
    pukcc: &Pukcc,
    scalar: &[u8; 32],
    point_sec1: &[u8; 65],
    output_sec1: &mut [u8; 65],
) -> Result<(), Error> {
    let result = cortex_m::interrupt::free(|_| {
        p256_scalar_mult_inner(pukcc, scalar, point_sec1, output_sec1, true)
    });
    if result.is_err() {
        output_sec1.fill(0);
    }
    result
}

/// [`p256_scalar_mult`] from a point known to be on the curve, such as the
/// generator.
pub(crate) fn p256_scalar_mult_trusted(
    pukcc: &Pukcc,
    scalar: &[u8; 32],
    point_sec1: &[u8; 65],
    output_sec1: &mut [u8; 65],
) -> Result<(), Error> {
    let result = cortex_m::interrupt::free(|_| {
        p256_scalar_mult_inner(pukcc, scalar, point_sec1, output_sec1, false)
    });
    if result.is_err() {
        output_sec1.fill(0);
    }
    result
}

fn p256_scalar_mult_inner(
    pukcc: &Pukcc,
    scalar: &[u8; 32],
    point_sec1: &[u8; 65],
    output_sec1: &mut [u8; 65],
    check_point: bool,
) -> Result<(), Error> {
    const LEN: usize = 32;
    const MODULUS: usize = CRYPTO_RAM;
    const CONSTANT: usize = MODULUS + LEN + 4;
    const POINT: usize = CONSTANT + LEN + 12;
    const POINT_Y: usize = POINT + LEN + 4;
    const POINT_Z: usize = POINT_Y + LEN + 4;
    const SCALAR: usize = POINT_Z + LEN + 4;
    const CURVE_A: usize = SCALAR + LEN + 4;
    const CURVE_B: usize = CURVE_A + LEN + 4;
    const WORKSPACE: usize = CURVE_B + LEN + 4;

    const P: [u8; LEN] = hex32(b"ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
    const A: [u8; LEN] = hex32(b"ffffffff00000001000000000000000000000000fffffffffffffffffffffffc");
    const B: [u8; LEN] = hex32(b"5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
    const N: [u8; LEN] = hex32(b"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

    if point_sec1[0] != 4
        || !less_than(&point_sec1[1..33], &P)
        || !less_than(&point_sec1[33..], &P)
        || !scalar_in_range(scalar, &N)
    {
        return Err(Error::InvalidOperand);
    }

    let result = (|| {
        self_test(pukcc)?;

        write_reversed_padded(MODULUS, &P, 4);
        zero(CONSTANT, LEN + 12);
        zero(POINT, 68);
        zero(WORKSPACE, 2 * LEN + 8);
        check(call(
            REDMOD_SETUP,
            c_abi::RedMod {
                nu1ModBase: near(MODULUS),
                nu1CnsBase: near(CONSTANT),
                u2ModLength: LEN as u16,
                nu1RBase: near(POINT),
                nu1XBase: near(WORKSPACE),
                ..Default::default()
            },
        ))?;

        write_reversed_padded(POINT, &point_sec1[1..33], 4);
        write_reversed_padded(POINT_Y, &point_sec1[33..], 4);
        zero(POINT_Z, LEN + 4);
        unsafe { (POINT_Z as *mut u8).write_volatile(1) };
        write_reversed_padded(SCALAR, scalar, 4);
        write_reversed_padded(CURVE_A, &A, 4);
        write_reversed_padded(CURVE_B, &B, 4);
        zero(WORKSPACE, CRYPTO_RAM_END - WORKSPACE);

        if check_point {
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
                PukclReturnCode::Ok => {}
                PukclReturnCode::Warning(PukclReturnCodeWarning::PointIsNotOnCurve) => {
                    return Err(Error::InvalidOperand);
                }
                status => return Err(hardware(status)),
            }
        }

        check(call(
            0,
            c_abi::ZpEccMulFast {
                nu1PointBase: near(POINT),
                nu1ModBase: near(MODULUS),
                nu1CnsBase: near(CONSTANT),
                nu1KBase: near(SCALAR),
                nu1ABase: near(CURVE_A),
                nu1Workspace: near(WORKSPACE),
                u2ModLength: LEN as u16,
                u2KLength: LEN as u16,
            },
        ))?;

        check(call(
            0,
            c_abi::ZpEcConvProjToAffine {
                nu1ModBase: near(MODULUS),
                nu1CnsBase: near(CONSTANT),
                u2ModLength: LEN as u16,
                nu1PointABase: near(POINT),
                nu1Workspace: near(WORKSPACE),
                ..Default::default()
            },
        ))?;

        output_sec1[0] = 4;
        read_reversed(POINT, &mut output_sec1[1..33]);
        read_reversed(POINT_Y, &mut output_sec1[33..]);
        Ok(())
    })();
    zero(CRYPTO_RAM, CRYPTO_RAM_END - CRYPTO_RAM);
    if result.is_err() {
        output_sec1.fill(0);
    }
    result
}

fn aligned_len(len: usize) -> usize {
    (len + 3) & !3
}

fn reduce_be(input: &[u8], modulus: &[u8], output: &mut [u8]) {
    output.fill(0);
    for byte in input {
        for bit in (0..8).rev() {
            let mut carry = (*byte >> bit) & 1;
            for digit in output.iter_mut().rev() {
                let next = *digit >> 7;
                *digit = (*digit << 1) | carry;
                carry = next;
            }
            if carry != 0 || !less_than(output, modulus) {
                subtract(output, modulus);
            }
        }
    }
}

/// `lhs < rhs` for big-endian values of equal length, in time independent of
/// their contents.
fn less_than(lhs: &[u8], rhs: &[u8]) -> bool {
    debug_assert_eq!(lhs.len(), rhs.len());
    let mut borrow = 0u16;
    for (left, right) in lhs.iter().rev().zip(rhs.iter().rev()) {
        borrow = (u16::from(*left).wrapping_sub(u16::from(*right) + borrow) >> 15) & 1;
    }
    bool::from(subtle::Choice::from(borrow as u8))
}

fn subtract(lhs: &mut [u8], rhs: &[u8]) {
    let mut borrow = false;
    for (left, right) in lhs.iter_mut().rev().zip(rhs.iter().rev()) {
        let (value, first) = left.overflowing_sub(*right);
        let (value, second) = value.overflowing_sub(u8::from(borrow));
        *left = value;
        borrow = first || second;
    }
}

/// Whether `value` lies in [1, order-1], in time independent of `value`.
fn scalar_in_range(value: &[u8], order: &[u8; 32]) -> bool {
    use subtle::ConstantTimeEq;
    let nonzero = !value.iter().fold(0u8, |any, byte| any | byte).ct_eq(&0);
    let below = subtle::Choice::from(u8::from(less_than(value, order)));
    bool::from(nonzero & below)
}

fn near(address: usize) -> u16 {
    address as u16
}

/// Panics unless `[address, address + len)` lies in Crypto RAM, which holds
/// no Rust object.
fn check_crypto_ram(address: usize, len: usize) {
    assert!(address >= CRYPTO_RAM && address.saturating_add(len) <= CRYPTO_RAM_END);
}

fn write_reversed(address: usize, source: &[u8]) {
    check_crypto_ram(address, source.len());
    for (index, byte) in source.iter().rev().enumerate() {
        unsafe { ((address + index) as *mut u8).write_volatile(*byte) };
    }
}

fn write_reversed_padded(address: usize, source: &[u8], padding: usize) {
    write_reversed(address, source);
    zero(address + source.len(), padding);
}

fn read_reversed(address: usize, output: &mut [u8]) {
    let len = output.len();
    check_crypto_ram(address, len);
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = unsafe { ((address + len - 1 - index) as *const u8).read_volatile() };
    }
}

const fn hex32(text: &[u8; 64]) -> [u8; 32] {
    let mut output = [0; 32];
    let mut index = 0;
    while index < output.len() {
        output[index] = (nibble(text[index * 2]) << 4) | nibble(text[index * 2 + 1]);
        index += 1;
    }
    output
}

const fn nibble(value: u8) -> u8 {
    match value {
        b'0'..=b'9' => value - b'0',
        b'a'..=b'f' => value - b'a' + 10,
        _ => panic!("invalid hex"),
    }
}

fn zero(address: usize, len: usize) {
    check_crypto_ram(address, len);
    for offset in 0..len {
        unsafe { ((address + offset) as *mut u8).write_volatile(0) };
    }
}
