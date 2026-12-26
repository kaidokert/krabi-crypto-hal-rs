//! RP2350 SHA-256 hardware adapter.
//!
//! The board must release `SHA256` from reset and grant the executing core
//! exclusive access before constructing [`Rp2350Hash`].
#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

use core::sync::atomic::{AtomicU32, Ordering};
use krabi_crypto_hal::{ErrorKind, ErrorType, Hash, HashParams, State, alg::Sha256};
#[cfg(not(test))]
mod engine;
#[cfg(not(test))]
use engine::Engine;
#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::Engine;
use zeroize::Zeroize;

mod hkdf;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status {
    Idle,
    Active,
    Poisoned,
}

// Only uniqueness matters. No peripheral state is published through this counter.
fn allocate_instance(next: &AtomicU32) -> Option<u32> {
    let mut id = next.load(Ordering::Relaxed);
    loop {
        let successor = id.checked_add(1)?;
        match next.compare_exchange_weak(id, successor, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return Some(id),
            Err(current) => id = current,
        }
    }
}

/// Hardware SHA-256 and HKDF-SHA256 machine owning the RP2350 `SHA256` peripheral.
///
/// The chaining value (`SUM0..7`) cannot be restored from software, so finish or
/// discard the active stream before starting another, including after an update error.
///
/// Dropping a token alone leaves the adapter busy until [`Self::reset`].
/// Dropping the adapter attempts to restore the SHA initial values and clear
/// the counters. Call [`Self::reset`] first if cleanup must be confirmed.
pub struct Rp2350Hash {
    instance: Option<u32>,
    hw: Engine,
    status: Status,
    generation: u64,
}

/// Active SHA-256 stream token bound to [`Rp2350Hash`].
///
/// The chaining value lives in the peripheral; this token holds only the buffered
/// partial block, byte count, adapter identity, generation, and failure flag.
pub struct Stream {
    instance: u32,
    generation: u64,
    tail: [u8; 64],
    bytes: u64,
    failed: bool,
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.tail.zeroize();
    }
}

impl Drop for Rp2350Hash {
    fn drop(&mut self) {
        if self.status != Status::Idle {
            let _ = self.hw.restart();
        }
    }
}

impl Rp2350Hash {
    /// Creates a new adapter taking ownership of the RP2350 `SHA256` peripheral.
    /// If the instance counter is exhausted, starting a stream returns
    /// [`ErrorKind::Poisoned`] instead of reusing a previous adapter's identity.
    #[cfg(not(test))]
    pub fn new(hw: rp235x_pac::SHA256) -> Self {
        Self::from_engine(Engine(hw))
    }

    fn from_engine(hw: Engine) -> Self {
        static NEXT_INSTANCE: AtomicU32 = AtomicU32::new(0);
        Self {
            instance: allocate_instance(&NEXT_INSTANCE),
            hw,
            status: Status::Idle,
            generation: 0,
        }
    }

    /// Abandons any active stream, including one whose token was dropped.
    ///
    /// A failed restart leaves the machine poisoned until a later `reset` succeeds.
    pub fn reset(&mut self) -> Result<(), ErrorKind> {
        self.status = Status::Poisoned;
        self.hw.restart()?;
        self.status = Status::Idle;
        Ok(())
    }

    fn require_idle(&self) -> Result<(), ErrorKind> {
        match self.status {
            Status::Active => Err(ErrorKind::Busy),
            Status::Poisoned => Err(ErrorKind::Poisoned),
            Status::Idle => Ok(()),
        }
    }

    fn check_stream(&self, s: &Stream) -> Result<(), ErrorKind> {
        if self.status != Status::Active
            || self.instance != Some(s.instance)
            || s.generation != self.generation
        {
            return Err(ErrorKind::InvalidInput);
        }
        Ok(())
    }

    fn finish(&self, s: &mut Stream, out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        if s.failed {
            return Err(ErrorKind::Poisoned);
        }
        let used = (s.bytes % 64) as usize;
        s.tail[used] = 0x80;
        s.tail[used + 1..].fill(0);
        if used >= 56 {
            self.hw.block(&s.tail)?;
            s.tail.fill(0);
        }
        s.tail[56..].copy_from_slice(&(s.bytes * 8).to_be_bytes());
        self.hw.block(&s.tail)?;
        self.hw.read_digest(out)
    }
}

impl ErrorType for Rp2350Hash {
    type Error = ErrorKind;
}

impl HashParams<Sha256> for Rp2350Hash {
    type State = Stream;
}

impl Hash<Sha256> for Rp2350Hash {
    fn init(&mut self) -> Result<State<Sha256, Stream>, ErrorKind> {
        self.require_idle()?;
        let instance = self.instance.ok_or(ErrorKind::Poisoned)?;
        // Never let a token retained across reset alias a later stream.
        self.generation = self.generation.checked_add(1).ok_or(ErrorKind::Poisoned)?;
        self.reset()?;
        self.status = Status::Active;
        Ok(State::new(Stream {
            instance,
            generation: self.generation,
            tail: [0; 64],
            bytes: 0,
            failed: false,
        }))
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Stream>,
        mut data: &[u8],
    ) -> Result<(), ErrorKind> {
        let s = state.as_inner_mut();
        self.check_stream(s)?;
        if s.failed {
            return Err(ErrorKind::Poisoned);
        }
        let used = (s.bytes % 64) as usize;
        let len = u64::try_from(data.len()).map_err(|_| ErrorKind::Length)?;
        s.bytes = s
            .bytes
            .checked_add(len)
            .filter(|n| *n <= u64::MAX / 8)
            .ok_or(ErrorKind::Length)?;
        s.failed = true;
        if used != 0 {
            let n = data.len().min(64 - used);
            s.tail[used..used + n].copy_from_slice(&data[..n]);
            if used + n < 64 {
                s.failed = false;
                return Ok(());
            }
            self.hw.block(&s.tail)?;
            data = &data[n..];
        }
        let (blocks, tail) = data.as_chunks::<64>();
        for block in blocks {
            self.hw.block(block)?;
        }
        s.tail[..tail.len()].copy_from_slice(tail);
        s.failed = false;
        Ok(())
    }

    fn finalize(
        &mut self,
        mut state: State<Sha256, Stream>,
        out: &mut [u8; 32],
    ) -> Result<(), ErrorKind> {
        out.zeroize();
        self.check_stream(state.as_inner())?;
        let mut digest = zeroize::Zeroizing::new([0; 32]);
        let result = self.finish(state.as_inner_mut(), &mut digest);
        // Always perform cleanup. Preserve a primary failure if both fail.
        result.and(self.reset())?;
        *out = *digest;
        Ok(())
    }

    fn discard_state(&mut self, state: State<Sha256, Stream>) -> Result<(), ErrorKind> {
        self.check_stream(state.as_inner())?;
        self.reset()
    }
}
