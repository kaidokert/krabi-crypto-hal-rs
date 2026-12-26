# krabi-crypto-hal-stm32

PAC-owned STM32 hardware cryptography adapters for `krabi-crypto-hal` and `rand_core`.

Select exactly one device feature. Each peripheral driver takes ownership of
its PAC singleton token (`pac::HASH`, `pac::AES` / `pac::CRYP`, `pac::PKA`,
`pac::RNG`) and returns it via `free(self)`. The board enables peripheral
clocks and resets before constructing the drivers.

| Feature | Target | `Stm32Hash` | `Stm32Aes` | `Stm32Pka` / `Stm32Signer` | `Stm32Rng` |
|---|---|---|---|---|---|
| `stm32f750` | `thumbv7em-none-eabihf` | SHA-256, Snapshot, HKDF | AES-128-GCM, AES-128 ECB | — | `TryRng` |
| `stm32f769` | `thumbv7em-none-eabihf` | — | — | — | `TryRng` |
| `stm32h735` | `thumbv7em-none-eabihf` | — (omitted in `stm32h7` 0.16 SVD) | AES-128-GCM, AES-128 ECB | — | `TryRng` |
| `stm32l562` | `thumbv8m.main-none-eabihf` | SHA-256, Snapshot, HKDF | AES-128-GCM, AES-128 ECB | P-256 Verify/Sign/KX, X25519 KX, ModExp (≤3072-bit) | `TryRng` |
| `stm32h533` | `thumbv8m.main-none-eabihf` | SHA-256, Snapshot, HKDF | AES-128-GCM (native) | P-256 Verify/Sign/KX, X25519 KX, ModExp (≤2048-bit) | `TryRng` |
