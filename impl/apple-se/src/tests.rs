use crate::{EnclaveSigningKey, SecureEnclave, der_to_raw};
use krabi_crypto_hal::alg::{EcdsaP256, P256};
use krabi_crypto_hal::{Error as _, ErrorKind, KeyExchange, Secret, Sign, SigningKey};
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use sha2::Digest;

fn fresh_entropy() -> [u8; 32] {
    let mut out = [0u8; 32];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut out).unwrap();
    out
}

fn sec1(raw: &[u8; 64]) -> [u8; 65] {
    let mut out = [0x04; 65];
    out[1..].copy_from_slice(raw);
    out
}

/// An enclave and one signing key, or `None` where the Secure Enclave is
/// absent or refused to this process. Any other failure is a defect.
fn enclave() -> Option<(SecureEnclave, SigningKey<EcdsaP256, EnclaveSigningKey>)> {
    let mut enclave = SecureEnclave::new();
    match enclave.generate_signing_key() {
        Ok(key) => Some((enclave, key)),
        Err(e) if matches!(e.kind(), ErrorKind::Denied | ErrorKind::Unsupported) => {
            eprintln!("skipped: no usable Secure Enclave ({e:?})");
            None
        }
        Err(e) => panic!("enclave key generation failed: {e:?}"),
    }
}

#[test]
fn signature_verifies_in_software() {
    let Some((mut enclave, key)) = enclave() else {
        return;
    };
    let mut public = [0u8; 64];
    enclave.public_key(&key, &mut public).unwrap();

    let message = b"CertificateVerify content";
    let digest: [u8; 32] = sha2::Sha256::digest(message).into();
    let mut signature = [0u8; 64];
    enclave
        .sign(&key, &digest, &fresh_entropy(), &mut signature)
        .unwrap();

    let verifier = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1(&public)).unwrap();
    let signature = p256::ecdsa::Signature::from_slice(&signature).unwrap();
    verifier
        .verify_prehash(&sha2::Sha256::digest(message), &signature)
        .expect("enclave signature over a SHA-256 digest");
    enclave.destroy_signing_key(key).unwrap();
}

#[test]
fn ecdh_agrees_with_software_peer() {
    let Some((mut enclave, _)) = enclave() else {
        return;
    };
    let mut ours = [0u8; 64];
    let secret: Secret<P256, _> = enclave.generate(&fresh_entropy(), &mut ours).unwrap();

    let peer = p256::SecretKey::from_slice(&[0x42; 32]).unwrap();
    let peer_public = peer.public_key().to_sec1_bytes();
    let peer_raw: [u8; 64] = peer_public[1..].try_into().unwrap();

    let mut shared = [0u8; 32];
    enclave.agree(secret, &peer_raw, &mut shared).unwrap();

    let our_public = p256::PublicKey::from_sec1_bytes(&sec1(&ours)).unwrap();
    let expect = p256::ecdh::diffie_hellman(peer.to_nonzero_scalar(), our_public.as_affine());
    assert_eq!(shared[..], expect.raw_secret_bytes()[..]);
}

#[test]
fn off_curve_peer_is_refused() {
    let Some((mut enclave, _)) = enclave() else {
        return;
    };
    let mut ours = [0u8; 64];
    let secret = enclave.generate(&fresh_entropy(), &mut ours).unwrap();
    let mut shared = [0u8; 32];
    assert_eq!(
        enclave
            .agree(secret, &[1; 64], &mut shared)
            .map_err(|e| e.kind()),
        Err(ErrorKind::InvalidInput)
    );
}

#[test]
fn abandoned_secret_can_be_discarded() {
    let Some((mut enclave, _)) = enclave() else {
        return;
    };
    let mut ours = [0u8; 64];
    let secret = enclave.generate(&fresh_entropy(), &mut ours).unwrap();
    enclave.discard_secret(secret).unwrap();
}

#[test]
fn private_key_does_not_export() {
    let Some((mut enclave, key)) = enclave() else {
        return;
    };
    assert!(enclave.private_key_exports(key.as_inner()).is_err());
}

#[test]
fn der_parser_is_strict() {
    let mut out = [0u8; 64];
    assert!(der_to_raw(&[0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07], &mut out).is_some());
    assert_eq!((out[31], out[63]), (5, 7));
    // A high first bit needs a leading zero, which is stripped.
    assert!(
        der_to_raw(
            &[0x30, 0x07, 0x02, 0x02, 0x00, 0x80, 0x02, 0x01, 0x07],
            &mut out
        )
        .is_some()
    );
    // A full-width r with its top bit set: 33 octets on the wire.
    let mut wide = vec![0x30, 0x26, 0x02, 0x21, 0x00];
    wide.extend_from_slice(&[0x80; 32]);
    wide.extend_from_slice(&[0x02, 0x01, 0x07]);
    assert!(der_to_raw(&wide, &mut out).is_some());
    assert_eq!((&out[..32], out[63]), (&[0x80; 32][..], 7));
    // 33 significant octets do not fit a P-256 scalar.
    let mut long = vec![0x30, 0x27, 0x02, 0x22, 0x00, 0x80];
    long.extend_from_slice(&[0x01; 32]);
    long.extend_from_slice(&[0x02, 0x01, 0x07]);
    assert!(der_to_raw(&long, &mut out).is_none());
    for bad in [
        &[][..],
        &[0x30],
        &[0x30, 0x06, 0x02],
        &[0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01], // truncated s
        &[0x30, 0x07, 0x02, 0x01, 0x05, 0x02, 0x01, 0x07, 0x00], // trailing octet
        &[0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x07], // empty INTEGER
        &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x07], // r = 0
        &[0x30, 0x07, 0x02, 0x02, 0x00, 0x05, 0x02, 0x01, 0x07], // non-minimal
        &[0x30, 0x06, 0x02, 0x01, 0x85, 0x02, 0x01, 0x07], // negative
    ] {
        assert!(der_to_raw(bad, &mut out).is_none(), "{bad:x?}");
    }
}

#[test]
#[ignore = "timing; run with -- --ignored --nocapture"]
fn throughput() {
    let Some((mut enclave, key)) = enclave() else {
        return;
    };
    let mut sig = [0u8; 64];
    let t = std::time::Instant::now();
    for _ in 0..20 {
        enclave
            .sign(&key, &[1; 32], &fresh_entropy(), &mut sig)
            .unwrap();
    }
    eprintln!(
        "ecdsa sign: {:.1} ms each",
        t.elapsed().as_secs_f64() * 50.0
    );
    let t = std::time::Instant::now();
    for _ in 0..20 {
        let mut public = [0u8; 64];
        let secret = enclave.generate(&fresh_entropy(), &mut public).unwrap();
        enclave.discard_secret(secret).unwrap();
    }
    eprintln!(
        "key generation: {:.1} ms each",
        t.elapsed().as_secs_f64() * 50.0
    );
}
