extern crate std;

use super::*;
use rand_core::TryRng;
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};

static TEST_LOCK: Mutex<()> = Mutex::new(());
static WORDS: Mutex<VecDeque<Result<u32, Pg26Error>>> = Mutex::new(VecDeque::new());

fn test_guard() -> MutexGuard<'static, ()> {
    let guard = TEST_LOCK.lock().unwrap();
    // No physical mailbox exists in the host build.
    unsafe { Pg26Crypto::recover_after_board_reset() }.unwrap();
    WORDS.lock().unwrap().clear();
    guard
}

pub(super) fn random(output: &mut [u8]) -> Result<(), Pg26Error> {
    assert!(BUSY.load(Ordering::Acquire));
    let mut words = WORDS.lock().unwrap();
    for word in output.as_chunks_mut::<4>().0 {
        word.copy_from_slice(
            &words
                .pop_front()
                .expect("unexpected request")?
                .to_le_bytes(),
        );
    }
    Ok(())
}

#[test]
fn host_refuses_unavailable_hardware() {
    let _guard = test_guard();
    assert_eq!(
        unsafe { Pg26Crypto::claim_after_board_init() }.err(),
        Some(Pg26Error::NotClaimed)
    );
    assert!(!CLAIMED.load(Ordering::Acquire));
}

#[test]
fn wrapped_secret_has_only_wrapped_storage() {
    assert_eq!(core::mem::size_of::<WrappedP256Secret>(), 60);
    fn wipes_on_drop<T: ZeroizeOnDrop>() {}
    wipes_on_drop::<WrappedP256Secret>();
    let mut secret = WrappedP256Secret(Zeroizing::new([0xa5; 60]));
    secret.zeroize();
    assert_eq!(*secret.0, [0; 60]);
}

#[test]
fn machine_implements_hal_traits() {
    use krabi_crypto_hal::alg::{Aes128Gcm, P256, Sha256};
    use krabi_crypto_hal::{Aead, AeadImportKey, Hash, HashSnapshot, Hkdf, KeyExchange};
    fn check<T>()
    where
        T: Aead<Aes128Gcm>
            + AeadImportKey<Aes128Gcm>
            + Hash<Sha256>
            + HashSnapshot<Sha256>
            + Hkdf<Sha256>
            + KeyExchange<P256>,
    {
    }
    check::<Pg26Machine<'_>>();
}

#[test]
fn hash_length_overflow_is_sticky() {
    let mut state = Pg26Sha256 {
        total: u32::MAX,
        ..Default::default()
    };
    state.update(&[0]);
    assert_eq!(state.snapshot(), Err(Pg26Error::InvalidLength));
}

#[test]
fn hkdf_empty_output_is_noop_and_error_wipes_partial_output() {
    let _guard = test_guard();
    let owner = Pg26Crypto::reserve().unwrap();
    let mut machine = owner.machine();
    use krabi_crypto_hal::Hkdf;
    assert_eq!(machine.expand(&[0; 32], b"", &mut []), Ok(()));

    let mut out = [0xa5; 48];
    assert_eq!(
        owner.hkdf_sha256(b"salt", b"ikm", b"", &mut out),
        Err(Pg26Error::NotClaimed)
    );
    assert_eq!(out, [0; 48]);
    out.fill(0xa5);
    let result = expand_with(&[0; 32], b"", &mut out, |_, parts, block| {
        if !parts[0].is_empty() {
            assert_eq!(parts[0], &[0x42; 32]);
            return Err(Pg26Error::Internal);
        }
        block.fill(0x42);
        Ok(())
    });
    assert_eq!(result, Err(Pg26Error::Internal));
    assert_eq!(out, [0; 48]);
}

#[test]
fn transcript_hash_retains_sticky_hardware_failure() {
    let _guard = test_guard();
    use krabi_crypto_hal::{Hash, HashSnapshot};
    let owner = Pg26Crypto::reserve().unwrap();
    let mut machine = owner.machine();
    let mut state = machine.init().unwrap();
    let expected = Err(Pg26Error::NotClaimed);
    assert_eq!(machine.update(&mut state, &[0xa5; 64]), expected);
    assert_eq!(machine.update(&mut state, b""), expected);
    assert_eq!(machine.snapshot(&state, &mut [0; 32]), expected);
    assert_eq!(machine.finalize(state, &mut [0; 32]), expected);
    assert_eq!(last_error(), Some(Pg26Error::NotClaimed));
    machine.init().unwrap();
    assert_eq!(last_error(), None);
    use krabi_crypto_hal::Hkdf;
    let mut prk = [0xa5; 32];
    assert_eq!(machine.extract(b"salt", b"ikm", &mut prk), expected);
    assert_eq!(prk, [0; 32]);
    assert_eq!(last_error(), Some(Pg26Error::NotClaimed));
}

#[test]
fn unknown_response_diagnostic_retains_raw_code() {
    let _guard = test_guard();
    record_pg26_error(Pg26Error::UnknownResponse(0x000d_0000));
    assert_eq!(last_error(), Some(Pg26Error::UnknownResponse(0x000d_0000)));
}

#[test]
fn repeated_tail_word_wipes_the_entire_request() {
    let _guard = test_guard();
    let owner = Pg26Crypto::reserve().unwrap();
    WORDS.lock().unwrap().extend([Ok(7), Ok(8), Ok(8)]);
    let mut output = [0xaa; 9];
    assert_eq!(
        owner.rng().try_fill_bytes(&mut output),
        Err(Pg26Error::EntropyHealth)
    );
    assert_eq!(output, [0; 9]);
    assert_eq!(owner.rng().try_next_u32(), Err(Pg26Error::Poisoned));
}

#[test]
fn repeated_word_across_owners_requires_reset() {
    let _guard = test_guard();
    WORDS.lock().unwrap().extend([Ok(7), Ok(7), Ok(7)]);
    let first = Pg26Crypto::reserve().unwrap();
    assert_eq!(first.rng().try_next_u32(), Ok(7));
    drop(first);
    let second = Pg26Crypto::reserve().unwrap();
    assert_eq!(second.rng().try_next_u32(), Err(Pg26Error::EntropyHealth));
    assert_eq!(
        unsafe { Pg26Crypto::recover_after_board_reset() },
        Err(Pg26Error::Busy)
    );
    assert_eq!(Pg26Crypto::reserve().err(), Some(Pg26Error::Busy));
    drop(second);
    assert_eq!(
        unsafe { Pg26Crypto::claim_after_board_init() }.err(),
        Some(Pg26Error::Poisoned)
    );
    unsafe { Pg26Crypto::recover_after_board_reset() }.unwrap();
    assert_eq!(Pg26Crypto::reserve().unwrap().rng().try_next_u32(), Ok(7));
}

#[test]
fn failed_tail_command_stops_retries() {
    let _guard = test_guard();
    let owner = Pg26Crypto::reserve().unwrap();
    WORDS
        .lock()
        .unwrap()
        .extend([Ok(7), Err(Pg26Error::Internal)]);
    let mut output = [0xaa; 5];
    assert_eq!(
        owner.rng().try_fill_bytes(&mut output),
        Err(Pg26Error::Internal)
    );
    assert_eq!(output, [0; 5]);
    assert_eq!(owner.rng().try_next_u32(), Err(Pg26Error::Poisoned));
}

#[test]
fn poisoned_mailbox_never_runs_a_waiting_operation() {
    let _guard = test_guard();
    for fault in [Pg26Error::Timeout, Pg26Error::MailboxProtocol] {
        unsafe { Pg26Crypto::recover_after_board_reset() }.unwrap();
        let _owner = Pg26Crypto::reserve().unwrap();
        let result = with_hardware(|_| {
            assert_eq!(
                with_hardware::<()>(|_| unreachable!()),
                Err(Pg26Error::Busy)
            );
            Err::<(), _>(fault)
        });
        assert_eq!(result, Err(fault));
        assert_eq!(
            with_hardware::<()>(|_| unreachable!()),
            Err(Pg26Error::Poisoned)
        );
        assert!(!BUSY.load(Ordering::Acquire));
    }
}

#[test]
fn one_shot_errors_replace_stale_diagnostics() {
    let _guard = test_guard();
    let owner = Pg26Crypto::reserve().unwrap();
    let check = |result: Result<(), Pg26Error>| {
        assert_eq!(result, Err(Pg26Error::NotClaimed));
        assert_eq!(last_error(), Some(Pg26Error::NotClaimed));
    };
    record_pg26_error(Pg26Error::InvalidPeer);
    check(owner.sha256(b"abc").map(|_| ()));
    record_pg26_error(Pg26Error::InvalidPeer);
    check(owner.hmac_sha256(b"key", b"msg").map(|_| ()));
    record_pg26_error(Pg26Error::InvalidPeer);
    check(owner.hkdf_sha256(b"salt", b"ikm", b"info", &mut [0; 32]));
}
