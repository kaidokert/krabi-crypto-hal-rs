//! TPM 2.0 P-256 signing and key-agreement adapter over `/dev/tpmrm0`.
//!
//! Keys are transient objects in the null hierarchy, flushed when closed.

use crate::LinuxError;
use krabi_crypto_hal::alg::{EcdsaP256, P256};
use krabi_crypto_hal::{
    ErrorKind, ErrorType, KeyExchange, KxParams, Secret, Sign, SignParams, SigningKey,
};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use tpm2_protocol::TpmWriter;
use tpm2_protocol::basic::{TpmHandle, TpmUint16};
use tpm2_protocol::data::{
    Tpm2bAuth, Tpm2bData, Tpm2bDigest, Tpm2bEccParameter, Tpm2bEccPoint, Tpm2bPublic,
    Tpm2bSensitive, Tpm2bSensitiveCreate, TpmAlgId, TpmEccCurve, TpmRc, TpmRcBase, TpmRh, TpmSt,
    TpmaObject, TpmaSession, TpmlPcrSelection, TpmsAuthCommand, TpmsEccParms, TpmsEccPoint,
    TpmsSchemeHash, TpmsSensitiveCreate, TpmtEccScheme, TpmtKdfScheme, TpmtPublic, TpmtSensitive,
    TpmtSigScheme, TpmtSymDefObject, TpmtTkHashcheck, TpmuAsymScheme, TpmuPublicId,
    TpmuPublicParms, TpmuSensitiveComposite, TpmuSigScheme, TpmuSignature,
};
use tpm2_protocol::frame::{
    TpmCreatePrimaryCommand, TpmCreatePrimaryResponse, TpmEcdhZGenCommand, TpmEcdhZGenResponse,
    TpmFlushContextCommand, TpmFlushContextResponse, TpmFrame, TpmGetRandomCommand,
    TpmGetRandomResponse, TpmLoadExternalCommand, TpmLoadExternalResponse, TpmResponse,
    TpmSignCommand, TpmSignResponse, TpmUnmarshalBody, tpm_marshal_command,
};
use zeroize::{Zeroize, Zeroizing};

const TPM_BUF_CAP: usize = 4096;

/// Monotonic instance ID so handles cannot be used across different `/dev/tpmrm0` opens.
static NEXT_TPM_ID: AtomicU64 = AtomicU64::new(1);

/// Maximum bytes requested per `TPM2_GetRandom`.
pub(crate) const TPM_RANDOM_CHUNK: usize = 32;

fn attr_imported() -> TpmaObject {
    TpmaObject::USER_WITH_AUTH | TpmaObject::NO_DA
}

fn attr_base() -> TpmaObject {
    TpmaObject::FIXED_TPM
        | TpmaObject::FIXED_PARENT
        | TpmaObject::SENSITIVE_DATA_ORIGIN
        | attr_imported()
}

fn pw_session() -> TpmsAuthCommand {
    TpmsAuthCommand {
        session_handle: TpmHandle::new(TpmRh::Pw.value()),
        nonce: Tpm2bDigest::default(),
        session_attributes: TpmaSession::empty(),
        hmac: Tpm2bAuth::default(),
    }
}

fn is_bad_point(code: u32) -> bool {
    match TpmRc::try_from(code) {
        Ok(TpmRc::Fmt0(TpmRcBase::NoResult)) => true,
        Ok(TpmRc::Fmt1(fmt1)) => fmt1.base == TpmRcBase::EccPoint,
        _ => false,
    }
}

fn pad_nonzero_coordinate(src: &[u8], out: &mut [u8]) -> Result<(), LinuxError> {
    if src.is_empty() || src.len() > out.len() {
        return Err(ErrorKind::Backend.into());
    }
    let pad = out.len() - src.len();
    out[..pad].fill(0);
    out[pad..].copy_from_slice(src);
    if src.iter().fold(0, |acc, &b| acc | b) == 0 {
        return Err(ErrorKind::Backend.into());
    }
    Ok(())
}

fn decode_response<R: TpmUnmarshalBody>(buf: &[u8], expected_tag: TpmSt) -> Result<R, LinuxError> {
    let resp = TpmResponse::cast(buf).map_err(|_| LinuxError::Other(ErrorKind::Backend))?;
    let rc = resp
        .rc()
        .map_err(|_| LinuxError::Other(ErrorKind::Backend))?;
    if rc != TpmRc::Fmt0(TpmRcBase::Success) {
        return Err(LinuxError::Tpm(rc.value()));
    }
    if resp
        .tag()
        .map_err(|_| LinuxError::Other(ErrorKind::Backend))?
        != expected_tag
    {
        return Err(ErrorKind::Backend.into());
    }
    resp.unmarshal::<R>()
        .map_err(|_| LinuxError::Other(ErrorKind::Backend))
}

/// Encode a `TPM2_GetRandom` command for `want` bytes into `buf`.
pub(crate) fn marshal_get_random(want: u16, buf: &mut [u8]) -> Result<usize, LinuxError> {
    let cmd = TpmGetRandomCommand {
        handles: [],
        bytes_requested: TpmUint16::from(want),
    };
    let mut writer = TpmWriter::new(buf);
    tpm_marshal_command(&cmd, TpmSt::NoSessions, &[], &mut writer)
        .map_err(|_| LinuxError::Other(ErrorKind::Backend))?;
    Ok(writer.len())
}

/// Decode a `TPM2_GetRandom` response into `out`, returning the byte count.
pub(crate) fn parse_get_random(response: &[u8], out: &mut [u8]) -> Result<usize, LinuxError> {
    let mut body = decode_response::<TpmGetRandomResponse>(response, TpmSt::NoSessions)?;
    let result = {
        let bytes: &[u8] = &body.random_bytes;
        if bytes.is_empty() || bytes.len() > out.len() {
            Err(ErrorKind::Backend.into())
        } else {
            out[..bytes.len()].copy_from_slice(bytes);
            Ok(bytes.len())
        }
    };
    body.random_bytes.zeroize();
    result
}

fn ecc_public_template(
    object_attributes: TpmaObject,
    scheme: TpmAlgId,
    unique_x: &[u8],
    unique_y: &[u8],
) -> Result<Tpm2bPublic, LinuxError> {
    let x = Tpm2bEccParameter::try_from(unique_x)
        .map_err(|_| LinuxError::Other(ErrorKind::InvalidInput))?;
    let y = Tpm2bEccParameter::try_from(unique_y)
        .map_err(|_| LinuxError::Other(ErrorKind::InvalidInput))?;
    let scheme_details = match scheme {
        TpmAlgId::Ecdsa | TpmAlgId::Ecdh => TpmuAsymScheme::Hash(TpmsSchemeHash {
            hash_alg: TpmAlgId::Sha256,
        }),
        _ => return Err(ErrorKind::InvalidInput.into()),
    };
    Ok(Tpm2bPublic {
        inner: TpmtPublic {
            object_type: TpmAlgId::Ecc,
            name_alg: TpmAlgId::Sha256,
            object_attributes,
            auth_policy: Tpm2bDigest::default(),
            parameters: TpmuPublicParms::Ecc(TpmsEccParms {
                symmetric: TpmtSymDefObject::default(),
                scheme: TpmtEccScheme {
                    scheme,
                    details: scheme_details,
                },
                curve_id: TpmEccCurve::NistP256,
                kdf: TpmtKdfScheme::default(),
            }),
            unique: TpmuPublicId::Ecc(TpmsEccPoint { x, y }),
        },
    })
}

fn build_load_external(
    scalar: &[u8; 32],
    public: &[u8; 64],
) -> Result<TpmLoadExternalCommand, LinuxError> {
    let sensitive_ecc = Tpm2bEccParameter::try_from(&scalar[..])
        .map_err(|_| LinuxError::Other(ErrorKind::InvalidInput))?;
    let in_private = Some(Tpm2bSensitive {
        inner: TpmtSensitive {
            sensitive_type: TpmAlgId::Ecc,
            auth_value: Tpm2bAuth::default(),
            seed_value: Tpm2bDigest::default(),
            sensitive: TpmuSensitiveComposite::Ecc(sensitive_ecc),
        },
    });
    let in_public = ecc_public_template(
        attr_imported() | TpmaObject::SIGN_ENCRYPT,
        TpmAlgId::Ecdsa,
        &public[..32],
        &public[32..],
    )?;
    Ok(TpmLoadExternalCommand {
        handles: [],
        in_private,
        in_public,
        hierarchy: TpmRh::Null,
    })
}

/// A TPM 2.0 reached through `/dev/tpmrm0`.
pub struct Tpm {
    file: File,
    id: u64,
}

/// A transient object handle and the public point the TPM reported for it.
pub struct TpmKey {
    owner: u64,
    handle: TpmHandle,
    public: [u8; 64],
}

impl Tpm {
    /// Open `/dev/tpmrm0`.
    pub fn open() -> Result<Self, LinuxError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tpmrm0")?;
        let id = NEXT_TPM_ID.fetch_add(1, Ordering::Relaxed);
        Ok(Self { file, id })
    }

    /// Create a P-256 signing key inside the TPM.
    pub fn generate_signing_key(&mut self) -> Result<SigningKey<EcdsaP256, TpmKey>, LinuxError> {
        self.create_primary(attr_base() | TpmaObject::SIGN_ENCRYPT, TpmAlgId::Ecdsa, &[])
            .map(SigningKey::new)
    }

    /// Load a P-256 signing key from its big-endian scalar and its public
    /// point `x || y`. The TPM refuses a scalar out of range or a point that
    /// is not its product with the generator, as `InvalidInput`.
    pub fn import_signing_key(
        &mut self,
        scalar: &[u8; 32],
        public: &[u8; 64],
    ) -> Result<SigningKey<EcdsaP256, TpmKey>, LinuxError> {
        let mut cmd = build_load_external(scalar, public)?;
        let resp: Result<TpmLoadExternalResponse, LinuxError> =
            self.transact(&cmd, TpmSt::NoSessions, &[]);
        if let Some(ref mut priv_area) = cmd.in_private
            && let TpmuSensitiveComposite::Ecc(ref mut ecc) = priv_area.inner.sensitive
        {
            ecc.zeroize();
        }
        let resp = match resp {
            Ok(r) => r,
            // Format-one codes (bit 7 set) indicate a rejected parameter.
            Err(LinuxError::Tpm(code)) if matches!(TpmRc::try_from(code), Ok(TpmRc::Fmt1(_))) => {
                return Err(ErrorKind::InvalidInput.into());
            }
            Err(LinuxError::Os(libc::ENOMEM)) => return Err(ErrorKind::NoSlot.into()),
            Err(e) => return Err(e),
        };
        Ok(SigningKey::new(TpmKey {
            owner: self.id,
            handle: resp.handles[0],
            public: *public,
        }))
    }

    fn transact<C: TpmFrame, R: TpmUnmarshalBody>(
        &mut self,
        cmd: &C,
        tag: TpmSt,
        sessions: &[TpmsAuthCommand],
    ) -> Result<R, LinuxError> {
        let mut tx = Zeroizing::new(vec![0u8; TPM_BUF_CAP]);
        let len = {
            let mut writer = TpmWriter::new(&mut tx[..]);
            tpm_marshal_command(cmd, tag, sessions, &mut writer)
                .map_err(|_| LinuxError::Other(ErrorKind::Backend))?;
            writer.len()
        };
        self.file.write_all(&tx[..len])?;

        let mut rx = Zeroizing::new(vec![0u8; TPM_BUF_CAP]);
        let n = loop {
            match self.file.read(&mut rx[..]) {
                Ok(n) => break n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        };
        decode_response::<R>(&rx[..n], tag)
    }

    fn random(&mut self, mut out: &mut [u8]) -> Result<(), LinuxError> {
        while !out.is_empty() {
            let want = out.len().min(TPM_RANDOM_CHUNK) as u16;
            let cmd = TpmGetRandomCommand {
                handles: [],
                bytes_requested: TpmUint16::from(want),
            };
            let mut resp: TpmGetRandomResponse = self.transact(&cmd, TpmSt::NoSessions, &[])?;
            let n = {
                let bytes: &[u8] = &resp.random_bytes;
                if bytes.is_empty() || bytes.len() > out.len() {
                    resp.random_bytes.zeroize();
                    return Err(ErrorKind::Backend.into());
                }
                let (head, _) = out.split_at_mut(bytes.len());
                head.copy_from_slice(bytes);
                bytes.len()
            };
            resp.random_bytes.zeroize();
            out = &mut out[n..];
        }
        Ok(())
    }

    /// A primary key from a template whose `unique.x` is fresh from the TPM
    /// and whose `unique.y` is `entropy`: without them the template is fixed,
    /// and the TPM derives the same key until the next reset.
    fn create_primary(
        &mut self,
        attributes: TpmaObject,
        scheme: TpmAlgId,
        entropy: &[u8],
    ) -> Result<TpmKey, LinuxError> {
        let mut fresh = Zeroizing::new([0u8; 32]);
        self.random(&mut fresh[..])?;
        let cmd = TpmCreatePrimaryCommand {
            handles: [TpmHandle::new(TpmRh::Null.value())],
            in_sensitive: Tpm2bSensitiveCreate {
                inner: TpmsSensitiveCreate::default(),
            },
            in_public: ecc_public_template(attributes, scheme, &fresh[..], entropy)?,
            outside_info: Tpm2bData::default(),
            creation_pcr: TpmlPcrSelection::default(),
        };
        let resp: TpmCreatePrimaryResponse =
            match self.transact(&cmd, TpmSt::Sessions, &[pw_session()]) {
                Ok(r) => r,
                Err(LinuxError::Os(libc::ENOMEM)) => return Err(ErrorKind::NoSlot.into()),
                Err(e) => return Err(e),
            };
        let handle = resp.handles[0];
        let point = match &resp.out_public.inner.unique {
            TpmuPublicId::Ecc(pt) => {
                let mut out = [0u8; 64];
                pad_nonzero_coordinate(&pt.x, &mut out[..32])
                    .and_then(|()| pad_nonzero_coordinate(&pt.y, &mut out[32..]))
                    .map(|()| out)
            }
            _ => Err(ErrorKind::Backend.into()),
        };
        match point {
            Ok(public) => Ok(TpmKey {
                owner: self.id,
                handle,
                public,
            }),
            Err(e) => {
                let _ = self.flush(handle);
                Err(e)
            }
        }
    }

    fn flush(&mut self, handle: TpmHandle) -> Result<(), LinuxError> {
        let cmd = TpmFlushContextCommand {
            handles: [],
            flush_handle: handle,
        };
        let _: TpmFlushContextResponse = self.transact(&cmd, TpmSt::NoSessions, &[])?;
        Ok(())
    }
}

impl ErrorType for Tpm {
    type Error = LinuxError;
}

impl KxParams<P256> for Tpm {
    /// A transient ECDH key in the TPM; the scalar never leaves it.
    type Secret = TpmKey;
}

impl KeyExchange<P256> for Tpm {
    /// The key is derived from the TPM's own random octets and `entropy`.
    fn generate(
        &mut self,
        entropy: &[u8; 32],
        public: &mut [u8; 64],
    ) -> Result<Secret<P256, TpmKey>, LinuxError> {
        public.fill(0);
        let key =
            self.create_primary(attr_base() | TpmaObject::DECRYPT, TpmAlgId::Ecdh, entropy)?;
        *public = key.public;
        Ok(Secret::new(key))
    }

    fn agree(
        &mut self,
        secret: Secret<P256, TpmKey>,
        peer: &[u8; 64],
        shared: &mut [u8; 32],
    ) -> Result<(), LinuxError> {
        let key = secret.into_inner();
        if key.owner != self.id {
            shared.zeroize();
            return Err(ErrorKind::InvalidInput.into());
        }
        let x = Tpm2bEccParameter::try_from(&peer[..32])
            .map_err(|_| LinuxError::Other(ErrorKind::InvalidInput))?;
        let y = Tpm2bEccParameter::try_from(&peer[32..])
            .map_err(|_| LinuxError::Other(ErrorKind::InvalidInput))?;
        let cmd = TpmEcdhZGenCommand {
            handles: [key.handle],
            in_point: Tpm2bEccPoint {
                inner: TpmsEccPoint { x, y },
            },
        };
        let result = self
            .transact::<_, TpmEcdhZGenResponse>(&cmd, TpmSt::Sessions, &[pw_session()])
            .and_then(|mut resp| {
                let r = pad_nonzero_coordinate(&resp.out_point.inner.x, shared);
                resp.out_point.inner.x.zeroize();
                resp.out_point.inner.y.zeroize();
                r
            });
        let result = result.and(self.flush(key.handle));
        if result.is_err() {
            shared.zeroize();
        }
        match result {
            Err(LinuxError::Tpm(code)) if is_bad_point(code) => Err(ErrorKind::InvalidInput.into()),
            other => other,
        }
    }

    fn discard_secret(&mut self, secret: Secret<P256, TpmKey>) -> Result<(), LinuxError> {
        let key = secret.into_inner();
        if key.owner != self.id {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.flush(key.handle)
    }
}

impl SignParams<EcdsaP256> for Tpm {
    /// A transient signing key in the TPM.
    type SigningKey = TpmKey;
}

impl Sign<EcdsaP256> for Tpm {
    fn public_key(
        &mut self,
        key: &SigningKey<EcdsaP256, TpmKey>,
        out: &mut [u8; 64],
    ) -> Result<(), LinuxError> {
        *out = key.as_inner().public;
        Ok(())
    }

    /// The TPM derives the nonce from its own generator; `entropy` is unused.
    fn sign(
        &mut self,
        key: &SigningKey<EcdsaP256, TpmKey>,
        input: &[u8; 32],
        _entropy: &[u8; 32],
        signature: &mut [u8; 64],
    ) -> Result<(), LinuxError> {
        if key.as_inner().owner != self.id {
            signature.zeroize();
            return Err(ErrorKind::InvalidInput.into());
        }
        let digest = Tpm2bDigest::try_from(&input[..])
            .map_err(|_| LinuxError::Other(ErrorKind::InvalidInput))?;
        let cmd = TpmSignCommand {
            handles: [key.as_inner().handle],
            digest,
            in_scheme: TpmtSigScheme {
                scheme: TpmAlgId::Ecdsa,
                details: TpmuSigScheme::Hash(TpmsSchemeHash {
                    hash_alg: TpmAlgId::Sha256,
                }),
            },
            validation: TpmtTkHashcheck {
                tag: TpmSt::HashCheck,
                hierarchy: TpmRh::Null,
                digest: Tpm2bDigest::default(),
            },
        };
        let result = self
            .transact::<_, TpmSignResponse>(&cmd, TpmSt::Sessions, &[pw_session()])
            .and_then(|resp| match resp.signature.signature {
                TpmuSignature::Ecdsa(ecc) if ecc.hash == TpmAlgId::Sha256 => {
                    pad_nonzero_coordinate(&ecc.signature_r, &mut signature[..32])?;
                    pad_nonzero_coordinate(&ecc.signature_s, &mut signature[32..])
                }
                _ => Err(ErrorKind::Backend.into()),
            });
        if result.is_err() {
            signature.zeroize();
        }
        result
    }

    fn destroy_signing_key(
        &mut self,
        key: SigningKey<EcdsaP256, TpmKey>,
    ) -> Result<(), LinuxError> {
        let key = key.into_inner();
        if key.owner != self.id {
            return Err(ErrorKind::InvalidInput.into());
        }
        self.flush(key.handle)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_coordinate_is_left_padded() {
        let mut out = [0xffu8; 32];
        pad_nonzero_coordinate(&[7, 9], &mut out).unwrap();
        assert_eq!(out[..30], [0; 30]);
        assert_eq!(out[30..], [7, 9]);
        assert!(pad_nonzero_coordinate(&[1; 33], &mut out).is_err());
        assert!(pad_nonzero_coordinate(&[], &mut out).is_err());
        assert!(pad_nonzero_coordinate(&[0, 0], &mut out).is_err());
    }

    #[test]
    fn a_bad_peer_point_is_recognised() {
        assert!(is_bad_point(0x1a7)); // TPM_RC_ECC_POINT, parameter 1
        assert!(is_bad_point(0x154)); // TPM_RC_NO_RESULT
        assert!(!is_bad_point(0x098)); // TPM_RC_SELECTOR
        assert!(!is_bad_point(0x922));
        assert!(!is_bad_point(0x101));
    }

    #[test]
    fn load_external_carries_the_scalar_and_point() {
        let cmd = build_load_external(&[0x11; 32], &[0x22; 64]).unwrap();
        let mut buf = [0u8; 256];
        let mut writer = TpmWriter::new(&mut buf);
        tpm_marshal_command(&cmd, TpmSt::NoSessions, &[], &mut writer).unwrap();
        let command = writer.as_bytes();
        assert_eq!(command.len(), 146);
        assert_eq!(command[6..10], 0x0167u32.to_be_bytes());
        assert_eq!(command[10..12], 40u16.to_be_bytes());
        assert_eq!(command[18..20], 32u16.to_be_bytes());
        assert_eq!(command[20..52], [0x11; 32]);
        assert_eq!(command[52..54], 88u16.to_be_bytes());
        assert_eq!(command[76..108], [0x22; 32]);
        assert_eq!(command[110..142], [0x22; 32]);
        assert_eq!(command[142..], 0x4000_0007u32.to_be_bytes());
    }

    #[test]
    fn a_response_must_carry_the_commands_tag() {
        let ok = |tag: TpmSt| {
            let mut r = tag.value().to_be_bytes().to_vec();
            r.extend(10u32.to_be_bytes());
            r.extend(0u32.to_be_bytes());
            r
        };
        assert!(
            decode_response::<TpmFlushContextResponse>(&ok(TpmSt::NoSessions), TpmSt::NoSessions)
                .is_ok()
        );
        assert!(
            decode_response::<TpmFlushContextResponse>(&ok(TpmSt::NoSessions), TpmSt::Sessions)
                .is_err()
        );
        let mut failed = ok(TpmSt::NoSessions);
        failed[6..].copy_from_slice(&0x922u32.to_be_bytes());
        assert!(matches!(
            decode_response::<TpmFlushContextResponse>(&failed, TpmSt::Sessions),
            Err(LinuxError::Tpm(0x922))
        ));
    }

    #[test]
    fn flush_context_marshals_to_expected_wire_length() {
        let cmd = TpmFlushContextCommand {
            handles: [],
            flush_handle: TpmHandle::new(0x8000_0000),
        };
        let mut buf = [0u8; 64];
        let mut writer = TpmWriter::new(&mut buf);
        tpm_marshal_command(&cmd, TpmSt::NoSessions, &[], &mut writer).unwrap();
        let bytes = writer.as_bytes();
        assert_eq!(bytes.len(), 14);
        assert_eq!(bytes[2..6], 14u32.to_be_bytes());
    }
}
