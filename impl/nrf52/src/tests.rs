use super::*;

#[derive(Default)]
pub(super) struct Engine {
    fail_after: Option<usize>,
    fail_error: Option<EcbError>,
    calls: usize,
}

impl Engine {
    pub(super) fn encrypt_block(
        &mut self,
        key: &[u8; 16],
        clear_text: &[u8; 16],
    ) -> Result<Zeroizing<[u8; 16]>, EcbError> {
        let idx = self.calls;
        self.calls += 1;
        if self.fail_after == Some(idx) {
            return Err(match self.fail_error {
                Some(EcbError::Stalled) => EcbError::Stalled,
                _ => EcbError::Aborted,
            });
        }
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = clear_text[i] ^ key[i];
        }
        Ok(Zeroizing::new(out))
    }
}

#[test]
fn encrypt_blocks_transforms_each_block() {
    let mut ecb = NrfEcb::from_engine(Engine::default());
    let key = ecb.import_block_key(&[0x5a; 16]).unwrap();
    let mut blocks = [[0x01; 16], [0xff; 16]];
    ecb.encrypt_blocks(&key, &mut blocks).unwrap();
    assert_eq!(blocks, [[0x5b; 16], [0xa5; 16]]);
}

#[test]
fn abort_zeroizes_all_blocks_without_poisoning() {
    let mut ecb = NrfEcb::from_engine(Engine {
        fail_after: Some(1),
        fail_error: Some(EcbError::Aborted),
        calls: 0,
    });
    let key = ecb.import_block_key(&[0x5a; 16]).unwrap();
    let mut blocks = [[0x01; 16], [0x02; 16]];
    assert_eq!(
        ecb.encrypt_blocks(&key, &mut blocks),
        Err(ErrorKind::Backend)
    );
    assert_eq!(blocks, [[0; 16]; 2]);

    // Subsequent calls still succeed after a transient abort.
    let mut next = [[0x01; 16]];
    ecb.encrypt_blocks(&key, &mut next).unwrap();
    assert_eq!(next, [[0x5b; 16]]);
}

#[test]
fn stall_zeroizes_blocks_and_poisons_adapter() {
    let mut ecb = NrfEcb::from_engine(Engine {
        fail_after: Some(1),
        fail_error: Some(EcbError::Stalled),
        calls: 0,
    });
    let key = ecb.import_block_key(&[0x5a; 16]).unwrap();
    let mut blocks = [[0x01; 16], [0x02; 16]];
    assert_eq!(
        ecb.encrypt_blocks(&key, &mut blocks),
        Err(ErrorKind::Poisoned)
    );
    assert_eq!(blocks, [[0; 16]; 2]);
    assert_eq!(
        ecb.import_block_key(&[0x5a; 16]).err(),
        Some(ErrorKind::Poisoned)
    );
    let mut more = [[0xaa; 16]];
    assert_eq!(
        ecb.encrypt_blocks(&key, &mut more),
        Err(ErrorKind::Poisoned)
    );
    assert_eq!(more, [[0; 16]]);
    // Empty slice remains a no-op even when poisoned.
    assert_eq!(ecb.encrypt_blocks(&key, &mut []), Ok(()));
}
