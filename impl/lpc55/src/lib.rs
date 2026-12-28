//! NXP LPC55S6x hardware cryptography adapter for `krabi-crypto-hal`.
//!
//! Wraps three on-chip peripherals via `lpc55-pac`:
//! - `HASHCRYPT`: programmed-I/O SHA-256, HKDF-SHA256, AES-128 ECB, and
//!   AES-128-GCM.
//! - `CASPER`: Montgomery modular exponentiation (`ModExp<PublicExp>`) and
//!   NIST P-256 (`Verify<EcdsaP256>`, `KeyExchange<P256>`, and `Sign<EcdsaP256>`
//!   via [`Lpc55Signer`]).
//! - `RNG`: fallible hardware TRNG ([`Lpc55Rng`]) implementing
//!   `rand_core::TryRng` and `rand_core::TryCryptoRng`.
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

#[cfg(target_arch = "arm")]
mod casper;
mod ghash;
#[cfg(target_arch = "arm")]
mod hashcrypt;
#[cfg(target_arch = "arm")]
mod p256;
#[cfg(target_arch = "arm")]
mod rng;

#[cfg(target_arch = "arm")]
pub use casper::Lpc55Casper;
#[cfg(target_arch = "arm")]
pub use hashcrypt::{Lpc55AesGcmKey, Lpc55AesKey, Lpc55Hashcrypt, Sha256State};
#[cfg(target_arch = "arm")]
pub use p256::{Lpc55P256Key, Lpc55Signer, P256Scalar};
#[cfg(target_arch = "arm")]
pub use rng::Lpc55Rng;
