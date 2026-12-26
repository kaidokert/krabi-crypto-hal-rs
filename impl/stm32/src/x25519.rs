//! RFC 7748 X25519 Montgomery ladder over PKA modular field operations.

use krabi_crypto_hal::ErrorKind;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Curve25519 field prime `p = 2^255 - 19` (big-endian).
pub(crate) const P25519: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xed,
];

/// `p - 2`, used for Fermat inversion `z^(p - 2) mod p`.
const P25519_MINUS_2: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xeb,
];

/// `(A - 2) / 4 = 121665` (big-endian).
const X25519_A24: [u8; 32] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
    0xdb, 0x41,
];

/// Field arithmetic operations modulo `2^255 - 19` backed by a PKA peripheral.
pub(crate) trait Field25519 {
    fn add(&mut self, a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind>;
    fn sub(&mut self, a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind>;
    fn mul(&mut self, a: &[u8; 32], b: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind>;
    fn inv(&mut self, z: &[u8; 32], exp: &[u8; 32], out: &mut [u8; 32]) -> Result<(), ErrorKind>;
}

fn cswap(swap: u8, lhs: &mut [u8; 32], rhs: &mut [u8; 32]) {
    let mask = 0u8.wrapping_sub(swap);
    for i in 0..32 {
        let selected = mask & (lhs[i] ^ rhs[i]);
        lhs[i] ^= selected;
        rhs[i] ^= selected;
    }
}

/// Decode a little-endian RFC 7748 u-coordinate into a big-endian field element mod `p`.
pub(crate) fn decode_u(peer_u_le: &[u8; 32]) -> [u8; 32] {
    let mut x1 = [0u8; 32];
    for i in 0..32 {
        x1[31 - i] = peer_u_le[i];
    }
    x1[0] &= 0x7f;
    if x1 >= P25519 {
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let value = x1[i] as i16 - P25519[i] as i16 - borrow;
            x1[i] = value as u8;
            borrow = i16::from(value < 0);
        }
    }
    x1
}

/// RFC 7748 X25519 scalar multiplication. Rejects an all-zero output with
/// [`ErrorKind::InvalidInput`].
pub(crate) fn ladder<F: Field25519>(
    field: &mut F,
    scalar_le: &[u8; 32],
    peer_u_le: &[u8; 32],
    output_le: &mut [u8; 32],
) -> Result<(), ErrorKind> {
    let mut scalar = Zeroizing::new(*scalar_le);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;

    let x1 = decode_u(peer_u_le);

    let mut x2 = Zeroizing::new([0u8; 32]);
    x2[31] = 1;
    let mut z2 = Zeroizing::new([0u8; 32]);
    let mut x3 = Zeroizing::new(x1);
    let mut z3 = Zeroizing::new([0u8; 32]);
    z3[31] = 1;
    let mut swap = 0u8;

    for t in (0..255).rev() {
        let bit = (scalar[t / 8] >> (t & 7)) & 1;
        swap ^= bit;
        cswap(swap, &mut x2, &mut x3);
        cswap(swap, &mut z2, &mut z3);
        swap = bit;

        let mut a = Zeroizing::new([0u8; 32]);
        let mut aa = Zeroizing::new([0u8; 32]);
        let mut b = Zeroizing::new([0u8; 32]);
        let mut bb = Zeroizing::new([0u8; 32]);
        let mut e = Zeroizing::new([0u8; 32]);
        let mut c = Zeroizing::new([0u8; 32]);
        let mut d = Zeroizing::new([0u8; 32]);
        let mut da = Zeroizing::new([0u8; 32]);
        let mut cb = Zeroizing::new([0u8; 32]);
        let mut sum = Zeroizing::new([0u8; 32]);
        let mut diff = Zeroizing::new([0u8; 32]);
        let mut tmp = Zeroizing::new([0u8; 32]);

        field.add(&x2, &z2, &mut a)?;
        field.mul(&a, &a, &mut aa)?;
        field.sub(&x2, &z2, &mut b)?;
        field.mul(&b, &b, &mut bb)?;
        field.sub(&aa, &bb, &mut e)?;
        field.add(&x3, &z3, &mut c)?;
        field.sub(&x3, &z3, &mut d)?;
        field.mul(&d, &a, &mut da)?;
        field.mul(&c, &b, &mut cb)?;
        field.add(&da, &cb, &mut sum)?;
        field.mul(&sum, &sum, &mut x3)?;
        field.sub(&da, &cb, &mut diff)?;
        field.mul(&diff, &diff, &mut tmp)?;
        field.mul(&x1, &tmp, &mut z3)?;
        field.mul(&aa, &bb, &mut x2)?;
        field.mul(&X25519_A24, &e, &mut tmp)?;
        field.add(&aa, &tmp, &mut sum)?;
        field.mul(&e, &sum, &mut z2)?;
    }

    cswap(swap, &mut x2, &mut x3);
    cswap(swap, &mut z2, &mut z3);

    let mut inverse = Zeroizing::new([0u8; 32]);
    field.inv(&z2, &P25519_MINUS_2, &mut inverse)?;
    let mut result = Zeroizing::new([0u8; 32]);
    field.mul(&x2, &inverse, &mut result)?;
    if bool::from(result.ct_eq(&[0; 32])) {
        return Err(ErrorKind::InvalidInput);
    }
    result.reverse();
    *output_le = *result;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_u_masks_top_bit_and_reduces_mod_p() {
        let mut base = [0u8; 32];
        base[0] = 9;
        let mut expected = [0u8; 32];
        expected[31] = 9;
        assert_eq!(decode_u(&base), expected);

        let mut masked = base;
        masked[31] |= 0x80;
        assert_eq!(decode_u(&masked), expected);

        // u = p + 9 = 2^255 - 10 (little-endian: [0xf6, 0xff, ..., 0x7f])
        let mut p_plus_9 = [0xffu8; 32];
        p_plus_9[0] = 0xf6;
        p_plus_9[31] = 0x7f;
        assert_eq!(decode_u(&p_plus_9), expected);
    }
}
