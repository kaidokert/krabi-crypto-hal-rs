//! Incremental SHA-256, HMAC and HKDF on the SAM D5x/E5x Integrity Check
//! Monitor.
//!
//! The ICM compresses whole blocks only: padding and the running length stay
//! in software. Each call starts from a user initial hash value, so the
//! running state is eight words of plain data and any number of hashes can be
//! in progress at once.

use atsamd_hal::icm::{HashArea, RegionControl, Regions, icm_algorithm};
use atsamd_hal::pac::Icm;
use core::cell::UnsafeCell;
use core::sync::atomic::{Ordering, compiler_fence};
use cortex_m::asm::dsb;
use krabi_crypto_hal::alg::Sha256;
use krabi_crypto_hal::{ErrorKind, ErrorType, Hash, HashParams, HashSnapshot, Hkdf, State};
use zeroize::{Zeroize, Zeroizing};

const BLOCK: usize = 64;
/// Blocks handed to the ICM per region pass, bounded by the stack copy.
const BATCH: usize = 4;
const SPIN_LIMIT: usize = 1_000_000;
/// Region 0's bit in each of ISR's four-bit, one-per-region flag fields.
const REGION_0: u8 = 1 << 0;

/// The longest message whose bit length SHA-256 can encode.
const MAX_LENGTH: u64 = u64::MAX / 8;

/// SHA-256's initial hash value, in the octet order the ICM keeps in memory.
const INITIAL: [u32; 8] = {
    const H: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut words = [0; 8];
    let mut index = 0;
    while index < 8 {
        words[index] = H[index].swap_bytes();
        index += 1;
    }
    words
};

/// Owns the ICM. The board enables its AHB and APB clocks first.
///
/// If a reset ever fails to stop the ICM, every later call returns
/// [`ErrorKind::Poisoned`] until the board resets the device.
pub struct Same5xIcm {
    peripheral: Icm,
    poisoned: bool,
}

impl Same5xIcm {
    /// Reset and take ownership of the ICM peripheral.
    pub fn new(peripheral: Icm) -> Self {
        let mut icm = Self {
            peripheral,
            poisoned: false,
        };
        icm.poisoned = icm.stop().is_err();
        icm
    }

    /// Return the peripheral, or `Err(self)` if a failed reset left the ICM
    /// poisoned.
    pub fn free(self) -> Result<Icm, Self> {
        if self.poisoned {
            Err(self)
        } else {
            Ok(self.peripheral)
        }
    }

    /// HMAC-SHA256 of the concatenated `parts` (RFC 2104).
    pub fn hmac_sha256(
        &mut self,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        let result = self.hmac_inner(key, parts, out);
        if result.is_err() {
            out.zeroize();
        }
        result
    }

    fn hmac_inner(
        &mut self,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        let mut block = Zeroizing::new([0; BLOCK]);
        if key.len() > BLOCK {
            let mut digest = Zeroizing::new([0; 32]);
            self.digest(key, &mut digest)?;
            block[..32].copy_from_slice(&digest[..]);
        } else {
            block[..key.len()].copy_from_slice(key);
        }

        let mut pad = Zeroizing::new([0; BLOCK]);
        pad.iter_mut()
            .zip(block.iter())
            .for_each(|(pad, key)| *pad = key ^ 0x36);
        let mut inner = Sha256State::new();
        inner.update(self, &pad[..])?;
        for part in parts {
            inner.update(self, part)?;
        }
        let mut inner_digest = Zeroizing::new([0; 32]);
        inner.finish(self, &mut inner_digest)?;

        pad.iter_mut()
            .zip(block.iter())
            .for_each(|(pad, key)| *pad = key ^ 0x5c);
        let mut outer = Sha256State::new();
        outer.update(self, &pad[..])?;
        outer.update(self, &inner_digest[..])?;
        outer.finish(self, out)
    }

    /// Reset the ICM and wait until it reports itself disabled, so it no
    /// longer reads or writes memory.
    fn stop(&self) -> Result<(), ErrorKind> {
        self.peripheral.ctrl().write(|w| w.swrst().set_bit());
        dsb();
        if spin(|| self.peripheral.sr().read().enable().bit_is_clear()) {
            Ok(())
        } else {
            Err(ErrorKind::Poisoned)
        }
    }

    /// Run the compression function over `data`, a whole number of blocks,
    /// from the chaining value `chain`, and write the new chaining value
    /// back.
    fn compress(&mut self, chain: &mut [u32; 8], data: &[u8]) -> Result<(), ErrorKind> {
        debug_assert!(data.len().is_multiple_of(BLOCK) && data.len() <= BLOCK * BATCH);
        if self.poisoned {
            return Err(ErrorKind::Poisoned);
        }
        if data.is_empty() {
            return Ok(());
        }
        let icm = &self.peripheral;
        // SAFETY: `&mut self` owns the singleton ICM, the only user of
        // `DMA_AREA`, and the ICM is stopped: `new` and every earlier pass end
        // in `stop`, and a failed `stop` poisons `self`.
        let DmaArea {
            regions,
            blocks,
            hash,
        } = unsafe { &mut *DMA_AREA.0.get() };
        blocks.0[..data.len()].copy_from_slice(data);
        let region = &mut regions.region0;
        region.raddr.set_region_address(blocks.0.as_ptr());
        region.rctrl = RegionControl {
            trsize: (data.len() / BLOCK - 1) as u16,
        };
        // The default suppresses every region flag. Raise only the two the
        // poll reads; these gate ISR flags, not the NVIC line, which IER
        // controls. End the list here.
        region.rcfg.reset_region_configuration_to_default();
        region.rcfg.set_rhien(false);
        region.rcfg.set_beien(false);
        region.rcfg.set_eom(true);
        region.rcfg.set_algo(icm_algorithm::Sha256);
        hash.region0 = [0; 8];

        icm.cfg().write(|w| w.uihash().set_bit().ualgo().sha256());
        for (index, word) in chain.iter().enumerate() {
            icm.uihval(index).write(|w| unsafe { w.val().bits(*word) });
        }
        // DSCR and HASH hold the 64- and 128-byte-aligned addresses
        // without their low bits.
        icm.dscr()
            .write(|w| unsafe { w.dasa().bits(regions as *const Regions as u32 >> 6) });
        icm.hash()
            .write(|w| unsafe { w.hasa().bits(hash as *const HashArea as u32 >> 7) });
        // Clear-on-read: discard anything a previous pass left.
        let _ = icm.isr().read();

        // The ICM reads the descriptor and blocks over the bus: drain the
        // store buffer before it starts.
        compiler_fence(Ordering::Release);
        dsb();
        icm.ctrl().write(|w| w.enable().set_bit());
        // ISR clears on read, so keep every flag seen across polls.
        let (mut completed, mut bus_error) = (0, 0);
        let finished = spin(|| {
            let isr = icm.isr().read();
            completed |= isr.rhc().bits();
            bus_error |= isr.rbe().bits();
            (completed | bus_error) & REGION_0 != 0
        });
        let stopped = self.stop();
        compiler_fence(Ordering::Acquire);
        // Volatile, so the compiler does not assume the ICM left the hash area
        // unchanged. The words are used only if the ICM stopped.
        let words = Zeroizing::new(unsafe { core::ptr::read_volatile(&hash.region0) });
        // A stalled ICM may still access `DMA_AREA`, but it is static and never
        // read again once poisoned, so wiping it is safe either way.
        blocks.zeroize();
        hash.region0.zeroize();
        compiler_fence(Ordering::SeqCst);
        if let Err(error) = stopped {
            self.poisoned = true;
            return Err(error);
        }

        if !finished || bus_error & REGION_0 != 0 {
            return Err(ErrorKind::Backend);
        }
        *chain = *words;
        Ok(())
    }
}

/// A running SHA-256: the chaining value, the unprocessed tail and the
/// message length. Wiped on drop.
#[derive(Clone)]
pub struct Sha256State {
    chain: [u32; 8],
    tail: [u8; BLOCK],
    tail_len: u8,
    length: u64,
    failed: bool,
}

impl Sha256State {
    fn new() -> Self {
        Self {
            chain: INITIAL,
            tail: [0; BLOCK],
            tail_len: 0,
            length: 0,
            failed: false,
        }
    }

    fn update(&mut self, icm: &mut Same5xIcm, mut data: &[u8]) -> Result<(), ErrorKind> {
        if self.failed {
            return Err(ErrorKind::Backend);
        }
        let result = (|| {
            self.length = u64::try_from(data.len())
                .ok()
                .and_then(|length| self.length.checked_add(length))
                .filter(|length| *length <= MAX_LENGTH)
                .ok_or(ErrorKind::Length)?;
            let tail_len = usize::from(self.tail_len);
            if tail_len > 0 {
                let take = data.len().min(BLOCK - tail_len);
                self.tail[tail_len..tail_len + take].copy_from_slice(&data[..take]);
                data = &data[take..];
                if tail_len + take < BLOCK {
                    self.tail_len = (tail_len + take) as u8;
                    return Ok(());
                }
                icm.compress(&mut self.chain, &self.tail)?;
                self.tail_len = 0;
            }
            let whole = data.len() - data.len() % BLOCK;
            for batch in data[..whole].chunks(BLOCK * BATCH) {
                icm.compress(&mut self.chain, batch)?;
            }
            let rest = &data[whole..];
            self.tail[..rest.len()].copy_from_slice(rest);
            self.tail_len = rest.len() as u8;
            Ok(())
        })();
        if result.is_err() {
            self.failed = true;
        }
        result
    }

    /// Pad and produce the digest without disturbing `self`.
    fn finish(&self, icm: &mut Same5xIcm, out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        if self.failed {
            out.zeroize();
            return Err(ErrorKind::Backend);
        }
        let tail_len = usize::from(self.tail_len);
        let mut last = Zeroizing::new([0; 2 * BLOCK]);
        last[..tail_len].copy_from_slice(&self.tail[..tail_len]);
        last[tail_len] = 0x80;
        let end = if tail_len < BLOCK - 8 {
            BLOCK
        } else {
            2 * BLOCK
        };
        last[end - 8..end].copy_from_slice(&(self.length * 8).to_be_bytes());
        let mut chain = Zeroizing::new(self.chain);
        if let Err(error) = icm.compress(&mut chain, &last[..end]) {
            out.zeroize();
            return Err(error);
        }
        for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(chain.iter()) {
            *bytes = word.to_le_bytes();
        }
        Ok(())
    }
}

impl Zeroize for Sha256State {
    fn zeroize(&mut self) {
        self.chain.zeroize();
        self.tail.zeroize();
        self.tail_len.zeroize();
        self.length.zeroize();
    }
}

impl Drop for Sha256State {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// The region descriptor, blocks and hash area the ICM reads and writes
/// over the bus. Static, so a stalled ICM can never reach a freed stack frame.
#[repr(C)]
struct DmaArea {
    regions: Regions,
    blocks: Blocks,
    hash: HashArea,
}

struct StaticDmaArea(UnsafeCell<DmaArea>);

// SAFETY: accessed only through `&mut Same5xIcm`, which owns the singleton
// ICM peripheral.
unsafe impl Sync for StaticDmaArea {}

static DMA_AREA: StaticDmaArea = StaticDmaArea(UnsafeCell::new(DmaArea {
    regions: Regions::default(),
    blocks: Blocks([0; BLOCK * BATCH]),
    hash: HashArea::default(),
}));

#[repr(C, align(64))]
struct Blocks([u8; BLOCK * BATCH]);

impl Zeroize for Blocks {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

fn spin(mut done: impl FnMut() -> bool) -> bool {
    (0..SPIN_LIMIT).any(|_| done())
}

impl ErrorType for Same5xIcm {
    type Error = ErrorKind;
}

impl HashParams<Sha256> for Same5xIcm {
    type State = Sha256State;
}

impl Hash<Sha256> for Same5xIcm {
    fn init(&mut self) -> Result<State<Sha256, Sha256State>, ErrorKind> {
        Ok(State::new(Sha256State::new()))
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Sha256State>,
        data: &[u8],
    ) -> Result<(), ErrorKind> {
        state.as_inner_mut().update(self, data)
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Sha256State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        state.as_inner().finish(self, out)
    }
}

impl HashSnapshot<Sha256> for Same5xIcm {
    fn snapshot(
        &mut self,
        state: &State<Sha256, Sha256State>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        state.as_inner().finish(self, out)
    }
}

impl Hkdf<Sha256> for Same5xIcm {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), ErrorKind> {
        let zero_salt = [0; 32];
        let salt = if salt.is_empty() { &zero_salt } else { salt };
        self.hmac_sha256(salt, &[ikm], prk)
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), ErrorKind> {
        if out.len() > 255 * 32 {
            return Err(ErrorKind::Length);
        }
        let mut previous = Zeroizing::new([0; 32]);
        let mut previous_len = 0;
        for (index, chunk) in out.chunks_mut(32).enumerate() {
            let counter = [(index + 1) as u8];
            let mut next = Zeroizing::new([0; 32]);
            if let Err(error) =
                self.hmac_sha256(prk, &[&previous[..previous_len], info, &counter], &mut next)
            {
                out.zeroize();
                return Err(error);
            }
            chunk.copy_from_slice(&next[..chunk.len()]);
            core::mem::swap(&mut previous, &mut next);
            previous_len = 32;
        }
        Ok(())
    }
}
