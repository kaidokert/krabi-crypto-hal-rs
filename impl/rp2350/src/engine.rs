use krabi_crypto_hal::ErrorKind;

pub(super) struct Engine(pub rp235x_pac::SHA256);

impl Engine {
    pub fn restart(&self) -> Result<(), ErrorKind> {
        self.0.csr().write(|w| {
            w.bswap()
                .set_bit()
                .err_wdata_not_rdy()
                .clear_bit_by_one()
                .start()
                .set_bit()
        });
        self.wait()
    }

    fn wait(&self) -> Result<(), ErrorKind> {
        for _ in 0..100_000 {
            let csr = self.0.csr().read();
            if csr.err_wdata_not_rdy().bit_is_set() {
                return Err(ErrorKind::Backend);
            }
            if csr.wdata_rdy().bit_is_set() && csr.sum_vld().bit_is_set() {
                return Ok(());
            }
        }
        Err(ErrorKind::Backend)
    }

    pub fn block(&self, block: &[u8; 64]) -> Result<(), ErrorKind> {
        self.wait()?;
        // RP2350 datasheet §12.13.2 and WDATA (Table 1391): readiness
        // drops after the 16th word. Each call writes exactly one block.
        for word in block.as_chunks::<4>().0 {
            // SAFETY: WDATA accepts every 32-bit pattern; BSWAP is enabled.
            self.0
                .wdata()
                .write(|w| unsafe { w.bits(u32::from_le_bytes(*word)) });
        }
        Ok(())
    }

    pub fn read_digest(&self, out: &mut [u8; 32]) -> Result<(), ErrorKind> {
        self.wait()?;
        let hw = &self.0;
        let words = [
            hw.sum0().read().bits(),
            hw.sum1().read().bits(),
            hw.sum2().read().bits(),
            hw.sum3().read().bits(),
            hw.sum4().read().bits(),
            hw.sum5().read().bits(),
            hw.sum6().read().bits(),
            hw.sum7().read().bits(),
        ];
        for (dst, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
            *dst = word.to_be_bytes();
        }
        Ok(())
    }
}
