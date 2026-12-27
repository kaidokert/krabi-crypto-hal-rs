//! Microchip SAM D5x/E5x hardware cryptography adapter.
//!
//! Enable one device feature (for example `same51j` or `same54p`) and the
//! peripheral features needed (`aes`, `hash`, `pukcc`, `sign`).
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

#[cfg(not(any(
    feature = "samd51g",
    feature = "samd51j",
    feature = "samd51n",
    feature = "samd51p",
    feature = "same51g",
    feature = "same51j",
    feature = "same51n",
    feature = "same53j",
    feature = "same53n",
    feature = "same54n",
    feature = "same54p",
)))]
compile_error!("select one SAM D5x/E5x device feature");

#[cfg(feature = "aes")]
mod aes_core;
#[cfg(feature = "aes")]
mod aes_hal;
#[cfg(feature = "hash")]
mod icm;
#[cfg(feature = "pukcc")]
mod pukcc;
#[cfg(feature = "pukcc")]
mod pukcc_hal;
#[cfg(feature = "sign")]
mod sign;

#[cfg(feature = "aes")]
pub use aes_hal::{Same5xAes, Same5xAesGcmKey, Same5xAesKey};
#[cfg(feature = "hash")]
pub use icm::{Same5xIcm, Sha256State};
#[cfg(feature = "pukcc")]
pub use pukcc_hal::{P256Scalar, Same5xPukcc};
#[cfg(feature = "sign")]
pub use sign::{Same5xP256Key, Same5xSigner};
