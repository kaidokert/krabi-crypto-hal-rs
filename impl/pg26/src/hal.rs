use super::*;
use krabi_crypto_hal::alg::Aes128Gcm;
use krabi_crypto_hal::{Aead, AeadError, AeadImportKey, AeadParams, ErrorKind, ErrorType, Key};
use krabi_crypto_hal::{Hash, HashParams, HashSnapshot, Hkdf, State, alg::Sha256};
use krabi_crypto_hal::{KeyExchange, KxParams, Secret, alg::P256};

impl ErrorType for Pg26Machine<'_> {
    type Error = Pg26Error;
}

impl krabi_crypto_hal::Error for Pg26Error {
    fn kind(&self) -> ErrorKind {
        match self {
            Self::Busy => ErrorKind::Busy,
            Self::NotClaimed | Self::NotInitialized => ErrorKind::NotReady,
            Self::Poisoned => ErrorKind::Poisoned,
            Self::InvalidLength => ErrorKind::Length,
            Self::InvalidParameter | Self::InvalidPeer => ErrorKind::InvalidInput,
            Self::Authorization => ErrorKind::Denied,
            _ => ErrorKind::Backend,
        }
    }
}

impl AeadParams<Aes128Gcm> for Pg26Machine<'_> {
    type Key = Aes128GcmKey;
}

impl AeadImportKey<Aes128Gcm> for Pg26Machine<'_> {
    fn import_key(&mut self, raw: &[u8; 16]) -> Result<Key<Aes128Gcm, Self::Key>, Self::Error> {
        diagnosed(|| Ok(Key::new(Aes128GcmKey(Zeroizing::new(*raw)))))
    }
}

impl Aead<Aes128Gcm> for Pg26Machine<'_> {
    fn seal(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &mut [u8; 16],
    ) -> Result<(), Self::Error> {
        diagnosed(|| {
            let raw = &key.as_inner().0;
            tag.zeroize();
            with_hardware(|hw| hw.gcm_encrypt(raw, nonce, aad, buf, tag)).inspect_err(|_| {
                buf.zeroize();
                tag.zeroize();
            })
        })
    }

    fn open(
        &mut self,
        key: &Key<Aes128Gcm, Self::Key>,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 16],
    ) -> Result<(), AeadError> {
        diagnosed(|| {
            let raw = &key.as_inner().0;
            with_hardware(|hw| hw.gcm_decrypt(raw, nonce, aad, buf, tag))
                .inspect_err(|_| buf.zeroize())
        })
        .map_err(|_| AeadError)
    }
}

impl KxParams<P256> for Pg26Machine<'_> {
    type Secret = WrappedP256Secret;
}

impl KeyExchange<P256> for Pg26Machine<'_> {
    fn generate(
        &mut self,
        _entropy: &[u8; 32],
        public: &mut [u8; 64],
    ) -> Result<Secret<P256, Self::Secret>, Self::Error> {
        diagnosed(|| {
            public.zeroize();
            // The SE generates its own scalar and exports only a wrapped blob.
            let mut wrapped = Zeroizing::new([0; 60]);
            with_hardware(|hw| {
                hw.generate_p256_wrapped(&mut wrapped)?;
                hw.p256_public(&wrapped, public)
            })
            .inspect_err(|_| public.zeroize())?;
            Ok(Secret::new(WrappedP256Secret(wrapped)))
        })
    }

    fn agree(
        &mut self,
        secret: Secret<P256, Self::Secret>,
        peer: &[u8; 64],
        shared: &mut [u8; 32],
    ) -> Result<(), Self::Error> {
        diagnosed(|| {
            shared.zeroize();
            let mut full = Zeroizing::new([0; 64]);
            // The SE reports off-curve inputs as CRYPTO_ERROR on the ECDH
            // command. Keep that interpretation local to this operation.
            with_hardware(|hw| hw.p256_ecdh(&secret.as_inner().0, peer, &mut full)).map_err(
                |err| match err {
                    Pg26Error::Crypto => Pg26Error::InvalidPeer,
                    other => other,
                },
            )?;
            if full[..32] == [0; 32] {
                return Err(Pg26Error::InvalidPeer);
            }
            shared.copy_from_slice(&full[..32]);
            Ok(())
        })
    }
}

impl HashParams<Sha256> for Pg26Machine<'_> {
    type State = Pg26Sha256;
}

impl Hash<Sha256> for Pg26Machine<'_> {
    fn init(&mut self) -> Result<State<Sha256, Self::State>, Self::Error> {
        diagnosed(|| Ok(State::new(Pg26Sha256::default())))
    }

    fn update(
        &mut self,
        state: &mut State<Sha256, Self::State>,
        data: &[u8],
    ) -> Result<(), Self::Error> {
        diagnosed(|| {
            let s = state.as_inner_mut();
            s.update(data);
            s.failed.map_or(Ok(()), Err)
        })
    }

    fn finalize(
        &mut self,
        state: State<Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), Self::Error> {
        self.snapshot(&state, out)
    }

    fn digest(&mut self, data: &[u8], out: &mut [u8; 32]) -> Result<(), Self::Error> {
        diagnosed(|| {
            out.zeroize();
            *out = self.0.sha256(data)?;
            Ok(())
        })
    }
}

impl HashSnapshot<Sha256> for Pg26Machine<'_> {
    fn snapshot(
        &mut self,
        state: &State<Sha256, Self::State>,
        out: &mut [u8; 32],
    ) -> Result<(), Self::Error> {
        diagnosed(|| {
            out.zeroize();
            *out = state.as_inner().snapshot()?;
            Ok(())
        })
    }
}

impl Hkdf<Sha256> for Pg26Machine<'_> {
    fn extract(&mut self, salt: &[u8], ikm: &[u8], prk: &mut [u8; 32]) -> Result<(), Self::Error> {
        diagnosed(|| extract(salt, ikm, prk))
    }

    fn expand(&mut self, prk: &[u8; 32], info: &[u8], out: &mut [u8]) -> Result<(), Self::Error> {
        diagnosed(|| expand(prk, info, out))
    }
}
