use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering, compiler_fence};

use cortex_m::asm::dsb;
use zeroize::Zeroizing;

use crate::{EcbError, pac};

/// Polls allowed for one block, which takes about 7 µs.
const SPIN_LIMIT: usize = 100_000;

#[repr(C, align(4))]
struct EcbData {
    key: [u8; 16],
    clear_text: [u8; 16],
    cipher_text: [u8; 16],
}

struct StaticDmaBuf(UnsafeCell<EcbData>);

// SAFETY: `StaticDmaBuf` is accessed exclusively through `&mut Engine`, which
// owns the singleton `pac::ECB` peripheral. Once `DMA_POISONED` is set after an
// unacknowledged stall it is scrubbed once and never accessed again.
unsafe impl Sync for StaticDmaBuf {}

// Static RAM buffer so EasyDMA never references a freed stack frame if a
// stalled transfer fails to acknowledge `TASKS_STOPECB`.
static DMA_BUF: StaticDmaBuf = StaticDmaBuf(UnsafeCell::new(EcbData {
    key: [0; 16],
    clear_text: [0; 16],
    cipher_text: [0; 16],
}));

static DMA_POISONED: AtomicBool = AtomicBool::new(false);

pub(super) struct Engine(pac::ECB);

impl Engine {
    pub(super) fn new(peripheral: pac::ECB) -> Self {
        Self(peripheral)
    }

    pub(super) fn into_inner(self) -> pac::ECB {
        self.0
    }

    pub(super) fn encrypt_block(
        &mut self,
        key: &[u8; 16],
        clear_text: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 16]>, EcbError> {
        if DMA_POISONED.load(Ordering::Acquire) {
            return Err(EcbError::Stalled);
        }

        let buf = DMA_BUF.0.get();
        // SAFETY: `&mut self` proves exclusive ownership of the singleton `ECB`
        // peripheral, and `DMA_POISONED` is false so no stalled EasyDMA transfer
        // can be accessing `DMA_BUF`.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*buf).key), *key);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*buf).clear_text), *clear_text);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*buf).cipher_text), [0; 16]);
        }

        let ecb = &self.0;
        ecb.intenclr
            .write(|w| w.endecb().clear().errorecb().clear());
        // SAFETY: `DMA_BUF` is a `'static` RAM `EcbData` structure valid for EasyDMA.
        ecb.ecbdataptr.write(|w| unsafe { w.bits(buf as u32) });
        clear_events(ecb);

        // EasyDMA reads the key and block from RAM: drain the store buffer first.
        compiler_fence(Ordering::Release);
        dsb();
        // SAFETY: writing 1 triggers `TASKS_STARTECB`.
        ecb.tasks_startecb.write(|w| unsafe { w.bits(1) });
        let finished =
            spin(|| ecb.events_endecb.read().bits() != 0 || ecb.events_errorecb.read().bits() != 0);
        if !finished {
            // SAFETY: writing 1 triggers `TASKS_STOPECB`.
            ecb.tasks_stopecb.write(|w| unsafe { w.bits(1) });
            if !spin(|| {
                ecb.events_errorecb.read().bits() != 0 || ecb.events_endecb.read().bits() != 0
            }) {
                DMA_POISONED.store(true, Ordering::Release);
                // SAFETY: `DMA_BUF` is static and never read again once poisoned, so a
                // late EasyDMA access can at most read zeros or leave one ciphertext
                // block; neither exposes the key.
                unsafe { scrub(buf) };
                return Err(EcbError::Stalled);
            }
        }
        compiler_fence(Ordering::Acquire);

        let ended = finished && ecb.events_errorecb.read().bits() == 0;
        clear_events(ecb);

        let out = if ended {
            // SAFETY: EasyDMA has completed and written `cipher_text`.
            Some(Zeroizing::new(unsafe {
                core::ptr::read_volatile(core::ptr::addr_of!((*buf).cipher_text))
            }))
        } else {
            None
        };

        // SAFETY: EasyDMA is idle (`ENDECB` or `ERRORECB` observed).
        unsafe { scrub(buf) };

        out.ok_or(EcbError::Aborted)
    }
}

/// Zeroes the key, plaintext, and ciphertext in the DMA buffer.
///
/// # Safety
///
/// `buf` must point to `DMA_BUF`, and the caller must hold `&mut Engine`.
unsafe fn scrub(buf: *mut EcbData) {
    // SAFETY: guaranteed by the caller.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*buf).key), [0; 16]);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*buf).clear_text), [0; 16]);
        core::ptr::write_volatile(core::ptr::addr_of_mut!((*buf).cipher_text), [0; 16]);
    }
    compiler_fence(Ordering::SeqCst);
}

/// Clears both events and reads one back so the writes land before the next task starts.
fn clear_events(ecb: &pac::ecb::RegisterBlock) {
    ecb.events_endecb.reset();
    ecb.events_errorecb.reset();
    let _ = ecb.events_errorecb.read();
    dsb();
}

fn spin(mut done: impl FnMut() -> bool) -> bool {
    (0..SPIN_LIMIT).any(|_| done())
}
