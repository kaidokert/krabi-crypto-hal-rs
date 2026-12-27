use crate::{
    Engine, Pse84CryptoError, checked_word,
    instruction::{Instruction, Resource},
};
use core::cell::UnsafeCell;
use core::sync::atomic::{Ordering, compiler_fence};
use psoc_pac_pse8x4::{CRYPTO, RegisterValue, crypto};
use zeroize::Zeroize;

const WAIT_LIMIT: usize = 2_000_000;
const OSCILLATOR_POLYNOMIAL: u32 = 0x04c1_1db7;

fn health_error(intr: crypto::Intr) -> bool {
    intr.tr_ap_detect_error().get() || intr.tr_rc_detect_error().get()
}

pub(crate) struct Hardware {
    trng_initialized: bool,
}

#[repr(C, align(32))]
struct DmaBlock([u8; 32]);

#[repr(C, align(32))]
struct DmaBuffers {
    key: DmaBlock,
    input: DmaBlock,
    output: DmaBlock,
}

struct DmaStorage(UnsafeCell<DmaBuffers>);

// SAFETY: every access occurs while the adapter's global BUSY lock is held.
unsafe impl Sync for DmaStorage {}

#[unsafe(link_section = ".pse84_crypto_dma")]
static DMA_STORAGE: DmaStorage = DmaStorage(UnsafeCell::new(DmaBuffers {
    key: DmaBlock([0; 32]),
    input: DmaBlock([0; 32]),
    output: DmaBlock([0; 32]),
}));

const _: () = assert!(core::mem::size_of::<DmaBlock>() == 32);
const _: () = assert!(core::mem::align_of::<DmaBlock>() == 32);

struct DmaGuard(&'static mut DmaBuffers);

impl DmaGuard {
    fn acquire(key: &[u8; 16], input: &[u8; 16]) -> Self {
        // SAFETY: `with_engine` holds the global BUSY lock for the guard's
        // lifetime, excluding concurrent access to `DMA_STORAGE`.
        let buffers = unsafe { &mut *DMA_STORAGE.0.get() };
        buffers.key.0.fill(0);
        buffers.key.0[..16].copy_from_slice(key);
        buffers.input.0.fill(0);
        buffers.input.0[..16].copy_from_slice(input);
        buffers.output.0.fill(0);
        Self(buffers)
    }
}

impl Drop for DmaGuard {
    fn drop(&mut self) {
        for block in [&mut self.0.key, &mut self.0.input, &mut self.0.output] {
            block.0.zeroize();
            clean_cache(block);
        }
    }
}

impl Hardware {
    pub(crate) fn start() -> Result<Self, Pse84CryptoError> {
        force_reset();
        // BLOCK=0 so software polls FIFO capacity and a wedged peripheral
        // cannot stall the CPU in an unbounded AHB wait state.
        // SAFETY: CRYPTO is exclusively owned via `Pse84Crypto` and BUSY.
        unsafe {
            CRYPTO.instr_ff_ctl().write(
                crypto::InstrFfCtl::new(0)
                    .event_level()
                    .set(1)
                    .block()
                    .set(false),
            );
            // Start from zero: the PAC reset value also selects NS and ECC.
            CRYPTO.ctl().write(
                crypto::Ctl::new(0)
                    .enabled()
                    .set(crypto::ctl::Enabled::ENABLED),
            );
            CRYPTO.ram_pwr_ctl().write(
                crypto::RamPwrCtl::new(0)
                    .pwr_mode()
                    .set(crypto::ram_pwr_ctl::PwrMode::ENABLED),
            );
            // W1C only the pending causes.
            let pending = CRYPTO.intr().read();
            if health_error(pending) {
                force_reset();
                return Err(Pse84CryptoError::EntropyHealth);
            }
            CRYPTO.intr().write(pending);
        }
        Ok(Self {
            trng_initialized: false,
        })
    }

    pub(crate) fn finish(mut self) -> Result<(), Pse84CryptoError> {
        let result = self.clear_register_file();
        force_reset();
        result
    }

    fn clear_register_file(&mut self) -> Result<(), Pse84CryptoError> {
        self.push(&[Instruction::Clear.encode()])?;
        self.wait_idle()
    }

    fn push(&mut self, words: &[u32]) -> Result<(), Pse84CryptoError> {
        for _ in 0..WAIT_LIMIT {
            // SAFETY: CRYPTO is exclusively owned via `Pse84Crypto` and BUSY.
            let used = unsafe { CRYPTO.instr_ff_status().read().used().get() };
            if usize::from(used) + words.len() <= 8 {
                for word in words {
                    // SAFETY: FIFO has room for `words.len()` entries.
                    unsafe {
                        CRYPTO
                            .instr_ff_wr()
                            .write(crypto::InstrFfWr::new(0).data32().set(*word))
                    };
                }
                return self.check_errors();
            }
        }
        Err(Pse84CryptoError::Timeout)
    }

    fn wait_idle(&mut self) -> Result<(), Pse84CryptoError> {
        for _ in 0..WAIT_LIMIT {
            self.check_errors()?;
            // SAFETY: CRYPTO is exclusively owned via `Pse84Crypto` and BUSY.
            if !unsafe { CRYPTO.status().read().busy().get() } {
                compiler_fence(Ordering::Acquire);
                return Ok(());
            }
        }
        Err(Pse84CryptoError::Timeout)
    }

    fn check_errors(&self) -> Result<(), Pse84CryptoError> {
        // SAFETY: CRYPTO is exclusively owned via `Pse84Crypto` and BUSY.
        let intr = unsafe { CRYPTO.intr().read() };
        if health_error(intr) {
            Err(Pse84CryptoError::EntropyHealth)
        } else if intr.instr_opc_error().get()
            || intr.instr_cc_error().get()
            || intr.bus_error().get()
            || intr.instr_dev_key_error().get()
        {
            Err(Pse84CryptoError::Hardware)
        } else {
            Ok(())
        }
    }

    fn start_fifo(&mut self, resource: Resource, address: u32) -> Result<(), Pse84CryptoError> {
        self.push(&[Instruction::Start(resource).encode(), address, 16])
    }

    fn block_move(
        &mut self,
        destination: Resource,
        source: Resource,
    ) -> Result<(), Pse84CryptoError> {
        self.push(&[Instruction::Move {
            destination,
            source,
        }
        .encode()])
    }

    fn initialize_trng(&mut self) -> Result<(), Pse84CryptoError> {
        if self.trng_initialized {
            return Ok(());
        }
        // SAFETY: CRYPTO is exclusively owned via `Pse84Crypto` and BUSY.
        unsafe {
            CRYPTO.tr_mon_cmd().write(crypto::TrMonCmd::default());
            CRYPTO.tr_ctl1().write(crypto::TrCtl1::default());
            CRYPTO.tr_garo_ctl().write(
                crypto::TrGaroCtl::new(0)
                    .polynomial31()
                    .set(OSCILLATOR_POLYNOMIAL),
            );
            CRYPTO.tr_firo_ctl().write(
                crypto::TrFiroCtl::new(0)
                    .polynomial31()
                    .set(OSCILLATOR_POLYNOMIAL),
            );
            CRYPTO.tr_ctl0().write(
                crypto::TrCtl0::new(0)
                    .init_delay()
                    .set(3)
                    .von_neumann_corr()
                    .set(true)
                    .stop_on_ap_detect()
                    .set(true)
                    .stop_on_rc_detect()
                    .set(true),
            );
            CRYPTO.tr_ctl1().write(
                crypto::TrCtl1::new(0)
                    .ro11_en()
                    .set(true)
                    .ro15_en()
                    .set(true)
                    .garo15_en()
                    .set(true)
                    .garo31_en()
                    .set(true)
                    .firo15_en()
                    .set(true)
                    .firo31_en()
                    .set(true),
            );
            CRYPTO
                .tr_mon_ctl()
                .write(crypto::TrMonCtl::new(0).bitstream_sel().set(2));
            // WINDOW_SIZE encodes the number of bits minus one.
            CRYPTO
                .tr_mon_rc_ctl()
                .write(crypto::TrMonRcCtl::new(0).cutoff_count8().set(32));
            CRYPTO.tr_mon_ap_ctl().write(
                crypto::TrMonApCtl::new(0)
                    .window_size()
                    .set(511)
                    .cutoff_count16()
                    .set(325),
            );
        }
        for _ in 0..WAIT_LIMIT {
            // SAFETY: CRYPTO is exclusively owned via `Pse84Crypto` and BUSY.
            let interrupts = unsafe { CRYPTO.intr().read() };
            if health_error(interrupts) {
                return Err(Pse84CryptoError::EntropyHealth);
            }
            if interrupts.tr_initialized().get() {
                // SAFETY: TRNG initialization completed; start health monitors.
                unsafe {
                    CRYPTO
                        .intr()
                        .write(crypto::Intr::new(0).tr_initialized().set(true));
                    CRYPTO.tr_mon_cmd().write(
                        crypto::TrMonCmd::new(0)
                            .start_ap()
                            .set(true)
                            .start_rc()
                            .set(true),
                    );
                }
                self.trng_initialized = true;
                return Ok(());
            }
        }
        Err(Pse84CryptoError::Timeout)
    }

    fn generate_random_word(&mut self) -> Result<u32, Pse84CryptoError> {
        // SAFETY: CRYPTO is exclusively owned via `Pse84Crypto` and BUSY.
        unsafe {
            CRYPTO
                .intr()
                .write(crypto::Intr::new(0).tr_data_available().set(true));
            CRYPTO
                .tr_ctl2()
                .write(crypto::TrCtl2::new(0).size().set(32));
            CRYPTO
                .tr_cmd()
                .write(crypto::TrCmd::new(0).start().set(true));
        }
        for _ in 0..WAIT_LIMIT {
            // SAFETY: CRYPTO is exclusively owned via `Pse84Crypto` and BUSY.
            let interrupts = unsafe { CRYPTO.intr().read() };
            if health_error(interrupts) {
                return Err(Pse84CryptoError::EntropyHealth);
            }
            if interrupts.tr_data_available().get() {
                // SAFETY: TR_DATA_AVAILABLE indicates a ready 32-bit TRNG word.
                let value = unsafe { CRYPTO.tr_result().read().data32().get() };
                unsafe {
                    CRYPTO.tr_result().write(crypto::TrResult::new(0));
                    CRYPTO
                        .intr()
                        .write(crypto::Intr::new(0).tr_data_available().set(true));
                }
                return Ok(value);
            }
        }
        Err(Pse84CryptoError::Timeout)
    }
}

impl Engine for Hardware {
    fn encrypt_block(
        &mut self,
        key: &[u8; 16],
        block: &[u8; 16],
    ) -> Result<[u8; 16], Pse84CryptoError> {
        use Resource::*;
        let dma = DmaGuard::acquire(key, block);
        clean_cache(&dma.0.key);
        clean_cache(&dma.0.input);
        clean_cache(&dma.0.output);
        let operation = (|| {
            self.start_fifo(Load0, dma.0.key.0.as_ptr() as u32)?;
            self.block_move(Key0, Load0)?;
            // SAFETY: CRYPTO is exclusively owned via `Pse84Crypto` and BUSY.
            unsafe {
                CRYPTO.aes_ctl().write(
                    crypto::AesCtl::new(0)
                        .key_size()
                        .set(crypto::aes_ctl::KeySize::AES_128),
                )
            };
            self.wait_idle()?;

            self.start_fifo(Load0, dma.0.input.0.as_ptr() as u32)?;
            self.start_fifo(Store, dma.0.output.0.as_mut_ptr() as u32)?;
            self.block_move(Block0, Load0)?;
            self.push(&[Instruction::Aes128.encode()])?;
            self.block_move(Store, Block1)?;
            self.wait_idle()
        })();
        if let Err(error) = operation {
            // Halt DMA while its aligned staging buffers are still live.
            force_reset();
            return Err(error);
        }
        invalidate_cache(&mut dma.0.output);
        let mut result = [0; 16];
        result.copy_from_slice(&dma.0.output.0[..16]);
        Ok(result)
    }

    fn random_word(&mut self) -> Result<u32, Pse84CryptoError> {
        let warmup = !self.trng_initialized;
        self.initialize_trng()?;
        checked_word(warmup, || self.generate_random_word())
    }
}

pub(crate) fn force_reset() {
    clear_sensitive_registers();
    // SAFETY: called under exclusive CRYPTO ownership.
    unsafe {
        CRYPTO.ctl().write(crypto::Ctl::new(0));
        CRYPTO.ram_pwr_ctl().write(crypto::RamPwrCtl::new(0));
    }
}

fn clear_sensitive_registers() {
    // SAFETY: called under exclusive CRYPTO ownership.
    unsafe {
        CRYPTO.tr_mon_cmd().write(crypto::TrMonCmd::new(0));
        CRYPTO.tr_ctl1().write(crypto::TrCtl1::new(0));
        CRYPTO.tr_ctl2().write(crypto::TrCtl2::new(0));
        CRYPTO.tr_result().write(crypto::TrResult::new(0));
        CRYPTO.aes_ctl().write(crypto::AesCtl::new(0));
    }
}

fn clean_cache(block: &DmaBlock) {
    compiler_fence(Ordering::Release);
    cortex_m::asm::dsb();
    if cortex_m::peripheral::SCB::dcache_enabled() {
        // SAFETY: touches only stateless cache-maintenance registers while
        // the global BUSY lock serializes adapter maintenance.
        let mut scb = unsafe { cortex_m::Peripherals::steal().SCB };
        scb.clean_dcache_by_address(block as *const DmaBlock as usize, 32);
    }
    compiler_fence(Ordering::Release);
}

fn invalidate_cache(block: &mut DmaBlock) {
    cortex_m::asm::dsb();
    compiler_fence(Ordering::Acquire);
    if cortex_m::peripheral::SCB::dcache_enabled() {
        // SAFETY: see `clean_cache`; the global BUSY lock excludes concurrent
        // adapter cache maintenance.
        let mut scb = unsafe { cortex_m::Peripherals::steal().SCB };
        // SAFETY: `DmaBlock` is a complete 32-byte aligned cache line, written
        // by DMA while the engine lock excludes CPU writers.
        unsafe {
            scb.invalidate_dcache_by_address(block as *mut DmaBlock as usize, 32);
        }
    }
    compiler_fence(Ordering::Acquire);
}
