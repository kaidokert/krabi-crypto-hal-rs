//! STM32 hardware cryptography adapters for [`krabi_crypto_hal`].
//!
//! Select exactly one device feature (`stm32f750`, `stm32f769`, `stm32h735`,
//! `stm32l562`, or `stm32h533`). Each peripheral adapter takes ownership of
//! its PAC singleton token (`pac::HASH`, `pac::AES` / `pac::CRYP`, `pac::PKA`,
//! `pac::RNG`) and returns it via `free(self)`. The board enables peripheral
//! clocks and resets before construction.

#![no_std]
#![warn(missing_docs)]

const _: () = assert!(
    cfg!(feature = "stm32f750") as u8
        + cfg!(feature = "stm32f769") as u8
        + cfg!(feature = "stm32h735") as u8
        + cfg!(feature = "stm32l562") as u8
        + cfg!(feature = "stm32h533") as u8
        == 1,
    "select exactly one STM32 device feature (stm32f750, stm32f769, stm32h735, stm32l562, stm32h533)"
);

mod chip;
pub use chip::pac;

#[cfg(any(feature = "_aes-v2", feature = "_aes-v3", feature = "_cryp"))]
mod aes;
#[cfg(any(feature = "_aes-v2", feature = "_aes-v3", feature = "_cryp"))]
pub use aes::Stm32Aes;

#[cfg(any(feature = "_hash-v2", feature = "_hash-v4"))]
mod hash;
#[cfg(any(feature = "_hash-v2", feature = "_hash-v4"))]
pub use hash::{Sha256State, Stm32Hash};

#[cfg(any(feature = "_pka-v1", feature = "_pka-v2"))]
mod p256;
#[cfg(any(feature = "_pka-v1", feature = "_pka-v2"))]
mod pka;
#[cfg(any(feature = "_pka-v1", feature = "_pka-v2"))]
mod rfc6979;
#[cfg(any(feature = "_pka-v1", feature = "_pka-v2"))]
mod sign;
#[cfg(any(feature = "_pka-v1", feature = "_pka-v2"))]
mod x25519;

#[cfg(any(feature = "_pka-v1", feature = "_pka-v2"))]
pub use pka::Stm32Pka;
#[cfg(any(feature = "_pka-v1", feature = "_pka-v2"))]
pub use sign::{P256Key, Stm32Signer};

#[cfg(feature = "_rng")]
mod rng;
#[cfg(feature = "_rng")]
pub use rng::Stm32Rng;
