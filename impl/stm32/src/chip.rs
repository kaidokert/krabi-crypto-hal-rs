//! Selected device PAC re-export and peripheral type aliases.

#[cfg(feature = "stm32f750")]
pub use stm32f7::stm32f750 as pac;

#[cfg(feature = "stm32f769")]
pub use stm32f7::stm32f769 as pac;

#[cfg(feature = "stm32h735")]
pub use stm32h7::stm32h735 as pac;

#[cfg(feature = "stm32l562")]
pub use stm32l5::stm32l562 as pac;

#[cfg(feature = "stm32h533")]
pub use stm32h5::stm32h533 as pac;

#[cfg(feature = "_cryp")]
pub type AesPeripheral = pac::CRYP;

#[cfg(any(feature = "_aes-v2", feature = "_aes-v3"))]
pub type AesPeripheral = pac::AES;
