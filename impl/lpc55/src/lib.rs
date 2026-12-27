//! NXP LPC55S6x hardware cryptography adapter for `krabi-crypto-hal`.
//!
//! Wraps the `HASHCRYPT` peripheral using programmed I/O (no DMA) for
//! SHA-256, HKDF-SHA256, AES-128 ECB, and AES-128-GCM.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

mod ghash;
#[cfg(target_arch = "arm")]
mod hashcrypt;

#[cfg(target_arch = "arm")]
pub use hashcrypt::{Lpc55AesGcmKey, Lpc55AesKey, Lpc55Hashcrypt, Sha256State};
