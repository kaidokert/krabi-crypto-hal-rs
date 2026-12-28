use crate::{
    KernelCrypto, KernelOneShot, LinuxError, MAX_AEAD_REQUEST, ONE_SHOT_MAX, Tpm, best_driver,
    parse_get_random,
};
use aes_gcm::aead::{AeadInPlace, KeyInit};
use krabi_crypto_hal::alg::P256;
use krabi_crypto_hal::{
    Aead, AeadError, AeadImportKey, Error as _, ErrorKind, Hash, HashSnapshot, KeyExchange, Secret,
    Sign,
};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use sha2::Digest;

fn response(code: u32, payload: &[u8]) -> Vec<u8> {
    let mut r = vec![0x80, 0x01];
    r.extend(((12 + payload.len()) as u32).to_be_bytes());
    r.extend(code.to_be_bytes());
    r.extend((payload.len() as u16).to_be_bytes());
    r.extend(payload);
    r
}

#[test]
fn tpm_response_is_parsed_strictly() {
    let mut out = [0u8; 32];
    assert_eq!(parse_get_random(&response(0, &[7; 20]), &mut out), Ok(20));
    assert_eq!(out[..20], [7; 20]);

    let mut bad_tag = response(0, &[1; 8]);
    bad_tag[1] = 0x02;
    assert_eq!(
        parse_get_random(&bad_tag, &mut out),
        Err(LinuxError::Other(ErrorKind::Backend))
    );

    let mut wrong_size = response(0, &[1; 8]);
    wrong_size[5] += 1;
    assert_eq!(
        parse_get_random(&wrong_size, &mut out),
        Err(LinuxError::Other(ErrorKind::Backend))
    );

    let mut trailing = response(0, &[1; 8]);
    trailing.push(0);
    trailing[5] += 1;
    assert_eq!(
        parse_get_random(&trailing, &mut out),
        Err(LinuxError::Other(ErrorKind::Backend))
    );

    let mut short_buffer = response(0, &[1; 8]);
    short_buffer[11] = 9;
    assert_eq!(
        parse_get_random(&short_buffer, &mut out),
        Err(LinuxError::Other(ErrorKind::Backend))
    );

    assert_eq!(
        parse_get_random(&response(0, &[]), &mut out),
        Err(LinuxError::Other(ErrorKind::Backend))
    );
    assert_eq!(
        parse_get_random(&response(0, &[1; 16]), &mut out[..8]),
        Err(LinuxError::Other(ErrorKind::Backend))
    );
    assert_eq!(
        parse_get_random(&[0x80, 0x01, 0, 0], &mut out),
        Err(LinuxError::Other(ErrorKind::Backend))
    );

    // A failure response carries only the header.
    let header = |code: u32| {
        let mut r = vec![0x80, 0x01, 0, 0, 0, 10];
        r.extend(code.to_be_bytes());
        r
    };
    let busy = parse_get_random(&header(0x922), &mut out);
    assert_eq!(busy, Err(LinuxError::Tpm(0x922)));
    assert_eq!(busy.map_err(|e| e.kind()), Err(ErrorKind::Busy));
    assert_eq!(
        parse_get_random(&header(0x100), &mut out).map_err(|e| e.kind()),
        Err(ErrorKind::NotReady)
    );
    assert_eq!(
        parse_get_random(&header(0x101), &mut out).map_err(|e| e.kind()),
        Err(ErrorKind::Backend)
    );
}

/// Returns `None` (logging a skip) when the kernel lacks the interface.
fn available<T>(what: &str, result: Result<T, LinuxError>) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(e) if matches!(e.kind(), ErrorKind::Unsupported | ErrorKind::Denied) => {
            eprintln!("skipped: kernel does not offer {what} here");
            None
        }
        Err(e) => panic!("{what}: {e:?}"),
    }
}

#[test]
fn kernel_sha256_matches_software() {
    let mut kernel = KernelCrypto::new();
    let Some(mut state) = available("hash sockets", kernel.init()) else {
        return;
    };
    let data: Vec<u8> = (0..200_000u32).map(|i| (i * 31 + 7) as u8).collect();
    kernel.update(&mut state, &data[..70_001]).unwrap();
    let mut mid = [0u8; 32];
    kernel.snapshot(&state, &mut mid).unwrap();
    assert_eq!(mid[..], sha2::Sha256::digest(&data[..70_001])[..]);
    kernel.update(&mut state, &data[70_001..]).unwrap();
    let mut out = [0u8; 32];
    kernel.finalize(state, &mut out).unwrap();
    assert_eq!(out[..], sha2::Sha256::digest(&data)[..]);

    kernel.digest(&[], &mut out).unwrap();
    assert_eq!(out[..], sha2::Sha256::digest([])[..]);
}

#[test]
fn kernel_gcm_matches_software_up_to_the_request_limit() {
    let mut kernel = KernelCrypto::new();
    let raw = [0x42u8; 16];
    let Some(key) = available("AEAD sockets", kernel.import_key(&raw)) else {
        return;
    };
    let soft = aes_gcm::Aes128Gcm::new(&raw.into());
    let nonce = [9u8; 12];
    let aad = b"header";

    for len in [0usize, 1, 4096, MAX_AEAD_REQUEST - aad.len() - 16] {
        let plain: Vec<u8> = (0..len).map(|i| (i * 13) as u8).collect();
        let mut expect = plain.clone();
        let expect_tag = soft
            .encrypt_in_place_detached(&nonce.into(), aad, &mut expect)
            .unwrap();
        let mut buf = plain.clone();
        let mut tag = [0u8; 16];
        kernel.seal(&key, &nonce, aad, &mut buf, &mut tag).unwrap();
        assert_eq!(buf, expect, "ciphertext at {len}");
        assert_eq!(tag[..], expect_tag[..], "tag at {len}");
        kernel.open(&key, &nonce, aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, plain, "plaintext at {len}");
    }
}

#[test]
fn kernel_gcm_refuses_oversized_and_forged_requests() {
    let mut kernel = KernelCrypto::new();
    let Some(key) = available("AEAD sockets", kernel.import_key(&[1; 16])) else {
        return;
    };
    let nonce = [0u8; 12];

    let mut big = vec![0u8; MAX_AEAD_REQUEST + 1];
    let mut tag = [0xffu8; 16];
    assert_eq!(
        kernel
            .seal(&key, &nonce, &[], &mut big, &mut tag)
            .map_err(|e| e.kind()),
        Err(ErrorKind::Length)
    );
    assert_eq!(tag, [0; 16], "tag cleared on a failed seal");

    let mut buf = *b"sixteen octets!!";
    kernel.seal(&key, &nonce, &[], &mut buf, &mut tag).unwrap();
    tag[3] ^= 0x10;
    assert_eq!(
        kernel.open(&key, &nonce, &[], &mut buf, &tag),
        Err(AeadError)
    );
    assert_eq!(buf, [0; 16], "buffer cleared on a failed open");

    // Empty AAD and empty payload must still authenticate the tag.
    let mut empty = [];
    kernel
        .seal(&key, &nonce, &[], &mut empty, &mut tag)
        .unwrap();
    kernel.open(&key, &nonce, &[], &mut empty, &tag).unwrap();
    tag[0] ^= 0x01;
    assert_eq!(
        kernel.open(&key, &nonce, &[], &mut empty, &tag),
        Err(AeadError)
    );
}

fn uncompressed(point: &[u8; 64]) -> p256::EncodedPoint {
    p256::EncodedPoint::from_untagged_bytes(point.into())
}

#[test]
#[ignore = "needs a TPM 2.0 at /dev/tpmrm0"]
fn tpm_ecdsa_signature_verifies_in_software() {
    let Some(mut tpm) = available("a TPM", Tpm::open()) else {
        return;
    };
    let key = tpm.generate_signing_key().unwrap();
    let mut public = [0u8; 64];
    tpm.public_key(&key, &mut public).unwrap();
    let verifier = p256::ecdsa::VerifyingKey::from_encoded_point(&uncompressed(&public)).unwrap();
    let digest: [u8; 32] = sha2::Sha256::digest(b"signed by the TPM").into();
    let mut signature = [0u8; 64];
    tpm.sign(&key, &digest, &[0; 32], &mut signature).unwrap();
    let signature = p256::ecdsa::Signature::from_slice(&signature).unwrap();
    verifier.verify_prehash(&digest, &signature).unwrap();
    let mut other = digest;
    other[0] ^= 1;
    assert!(verifier.verify_prehash(&other, &signature).is_err());
    tpm.destroy_signing_key(key).unwrap();
}

#[test]
#[ignore = "needs a TPM 2.0 at /dev/tpmrm0"]
fn tpm_generates_a_different_key_every_time() {
    let Some(mut tpm) = available("a TPM", Tpm::open()) else {
        return;
    };
    let (mut first, mut second) = ([0u8; 64], [0u8; 64]);
    let a = tpm.generate_signing_key().unwrap();
    let b = tpm.generate_signing_key().unwrap();
    tpm.public_key(&a, &mut first).unwrap();
    tpm.public_key(&b, &mut second).unwrap();
    assert_ne!(first, second);
    tpm.destroy_signing_key(a).unwrap();
    tpm.destroy_signing_key(b).unwrap();

    let x: Secret<P256, _> = tpm.generate(&[0; 32], &mut first).unwrap();
    let y: Secret<P256, _> = tpm.generate(&[0; 32], &mut second).unwrap();
    assert_ne!(first, second);
    tpm.discard_secret(x).unwrap();
    tpm.discard_secret(y).unwrap();
}

#[test]
#[ignore = "needs a TPM 2.0 at /dev/tpmrm0"]
fn tpm_signs_with_an_imported_key() {
    let Some(mut tpm) = available("a TPM", Tpm::open()) else {
        return;
    };
    let soft = p256::ecdsa::SigningKey::from_slice(&[0x3c; 32]).unwrap();
    let mut public = [0u8; 64];
    public.copy_from_slice(&soft.verifying_key().to_encoded_point(false).as_bytes()[1..]);
    let key = tpm.import_signing_key(&[0x3c; 32], &public).unwrap();
    let digest: [u8; 32] = sha2::Sha256::digest(b"signed with an imported key").into();
    let mut signature = [0u8; 64];
    tpm.sign(&key, &digest, &[0; 32], &mut signature).unwrap();
    let signature = p256::ecdsa::Signature::from_slice(&signature).unwrap();
    soft.verifying_key()
        .verify_prehash(&digest, &signature)
        .unwrap();
    tpm.destroy_signing_key(key).unwrap();

    let mut wrong = public;
    wrong[63] ^= 1;
    assert_eq!(
        tpm.import_signing_key(&[0x3c; 32], &wrong)
            .map(|_| ())
            .map_err(|e| e.kind()),
        Err(ErrorKind::InvalidInput)
    );
}

#[test]
#[ignore = "needs a TPM 2.0 at /dev/tpmrm0"]
fn tpm_ecdh_agrees_with_software() {
    let Some(mut tpm) = available("a TPM", Tpm::open()) else {
        return;
    };
    let mut tpm_public = [0u8; 64];
    let secret: Secret<P256, _> = tpm.generate(&[0; 32], &mut tpm_public).unwrap();
    let peer = p256::SecretKey::from_slice(&[0x5a; 32]).unwrap();
    let peer_point = peer.public_key().to_encoded_point(false);
    let mut peer_public = [0u8; 64];
    peer_public.copy_from_slice(&peer_point.as_bytes()[1..]);
    let mut shared = [0u8; 32];
    tpm.agree(secret, &peer_public, &mut shared).unwrap();
    let tpm_key = p256::PublicKey::from_encoded_point(&uncompressed(&tpm_public)).unwrap();
    let expect = p256::ecdh::diffie_hellman(peer.to_nonzero_scalar(), tpm_key.as_affine());
    assert_eq!(shared[..], expect.raw_secret_bytes()[..]);
}

#[test]
#[ignore = "needs a TPM 2.0 at /dev/tpmrm0"]
fn tpm_rejects_a_point_off_the_curve_and_releases_the_key() {
    let Some(mut tpm) = available("a TPM", Tpm::open()) else {
        return;
    };
    // More keys than a TPM holds at once, so a leaked handle would surface
    // as an object-memory error.
    for _ in 0..8 {
        let mut public = [0u8; 64];
        let secret: Secret<P256, _> = tpm.generate(&[0; 32], &mut public).unwrap();
        let mut shared = [0xffu8; 32];
        assert_eq!(
            tpm.agree(secret, &[1; 64], &mut shared)
                .map_err(|e| e.kind()),
            Err(ErrorKind::InvalidInput)
        );
        assert_eq!(shared, [0; 32]);
        let unused: Secret<P256, _> = tpm.generate(&[0; 32], &mut public).unwrap();
        tpm.discard_secret(unused).unwrap();
    }
}

#[test]
fn the_highest_priority_public_driver_is_reported() {
    let proc_crypto = "\
name         : sha256
driver       : sha256-generic
priority     : 100
internal     : no

name         : sha256
driver       : sha256-ce
priority     : 200
internal     : no

name         : sha256
driver       : __sha256-engine
priority     : 900
internal     : yes

name         : gcm(aes)
driver       : gcm-aes-ce
priority     : 300
";
    assert_eq!(
        best_driver(proc_crypto, "sha256").as_deref(),
        Some("sha256-ce")
    );
    assert_eq!(
        best_driver(proc_crypto, "sha256-generic").as_deref(),
        Some("sha256-generic")
    );
    assert_eq!(best_driver(proc_crypto, "sha512"), None);
}

#[test]
fn one_shot_kernel_sha256_matches_software() {
    let mut kernel = KernelOneShot::new();
    let Some(mut state) = available("hash sockets", kernel.init()) else {
        return;
    };
    let driver = kernel.driver().unwrap();
    assert!(!driver.is_empty());
    let data: Vec<u8> = (0..5000u32).map(|i| (i * 7) as u8).collect();
    kernel.update(&mut state, &data[..1234]).unwrap();
    let mut mid = [0u8; 32];
    kernel.snapshot(&state, &mut mid).unwrap();
    assert_eq!(mid[..], sha2::Sha256::digest(&data[..1234])[..]);
    kernel.update(&mut state, &data[1234..]).unwrap();
    let mut out = [0u8; 32];
    kernel.finalize(state, &mut out).unwrap();
    assert_eq!(out[..], sha2::Sha256::digest(&data)[..]);
    kernel.digest(b"", &mut out).unwrap();
    assert_eq!(out[..], sha2::Sha256::digest([])[..]);
    let long = vec![0u8; ONE_SHOT_MAX + 1];
    assert_eq!(
        kernel.digest(&long, &mut out).map_err(|e| e.kind()),
        Err(ErrorKind::Length)
    );
    kernel.digest(&long[1..], &mut out).unwrap();
    assert_eq!(out[..], sha2::Sha256::digest(&long[1..])[..]);
}

#[test]
fn a_named_generic_driver_is_bound_and_reported() {
    let mut kernel = KernelCrypto::new().with_sha256_driver("sha256-generic");
    let Some(driver) = available("sha256-generic", kernel.sha256_driver()) else {
        return;
    };
    assert_eq!(driver, "sha256-generic");
    let mut out = [0u8; 32];
    kernel.digest(b"abc", &mut out).unwrap();
    assert_eq!(out[..], sha2::Sha256::digest(b"abc")[..]);
}
