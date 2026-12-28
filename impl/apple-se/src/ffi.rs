//! Security.framework and Core Foundation, behind typed owning wrappers.
//!
//! Every `unsafe` in the crate is in this file. Each wrapper holds one kind
//! of object, so passing a dictionary where data is expected does not
//! compile, and each releases its reference on drop.

use core::ffi::c_void;
use core::ptr;
use core_foundation_sys::base::{CFIndex, CFRelease, kCFAllocatorDefault};
use core_foundation_sys::data::{CFDataCreate, CFDataGetBytePtr, CFDataGetLength, CFDataRef};
use core_foundation_sys::dictionary::{
    CFDictionaryCreateMutable, CFDictionaryRef, CFDictionarySetValue, CFMutableDictionaryRef,
    kCFTypeDictionaryKeyCallBacks, kCFTypeDictionaryValueCallBacks,
};
use core_foundation_sys::error::{CFErrorGetCode, CFErrorRef};
use core_foundation_sys::number::{CFNumberCreate, kCFBooleanFalse, kCFNumberSInt32Type};
use core_foundation_sys::string::CFStringRef;

type SecKeyRef = *const c_void;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    static kSecAttrKeyType: CFStringRef;
    static kSecAttrKeyTypeECSECPrimeRandom: CFStringRef;
    static kSecAttrKeySizeInBits: CFStringRef;
    static kSecAttrTokenID: CFStringRef;
    static kSecAttrTokenIDSecureEnclave: CFStringRef;
    static kSecAttrIsPermanent: CFStringRef;
    static kSecPrivateKeyAttrs: CFStringRef;
    static kSecAttrKeyClass: CFStringRef;
    static kSecAttrKeyClassPublic: CFStringRef;
    static kSecKeyAlgorithmECDSASignatureDigestX962SHA256: CFStringRef;
    static kSecKeyAlgorithmECDHKeyExchangeStandard: CFStringRef;

    fn SecKeyCreateRandomKey(parameters: CFDictionaryRef, error: *mut CFErrorRef) -> SecKeyRef;
    fn SecKeyCopyPublicKey(key: SecKeyRef) -> SecKeyRef;
    fn SecKeyCopyExternalRepresentation(key: SecKeyRef, error: *mut CFErrorRef) -> CFDataRef;
    fn SecKeyCreateSignature(
        key: SecKeyRef,
        algorithm: CFStringRef,
        data: CFDataRef,
        error: *mut CFErrorRef,
    ) -> CFDataRef;
    fn SecKeyCreateWithData(
        data: CFDataRef,
        attributes: CFDictionaryRef,
        error: *mut CFErrorRef,
    ) -> SecKeyRef;
    fn SecKeyCopyKeyExchangeResult(
        private_key: SecKeyRef,
        algorithm: CFStringRef,
        public_key: SecKeyRef,
        parameters: CFDictionaryRef,
        error: *mut CFErrorRef,
    ) -> CFDataRef;
}

/// A failed Security.framework call, with its OSStatus when one was given.
pub struct OsError(pub Option<CFIndex>);

impl OsError {
    /// Takes ownership of a `CFError` out-parameter.
    fn take(error: CFErrorRef) -> Self {
        if error.is_null() {
            return Self(None);
        }
        // SAFETY: a non-null out-parameter is a live +1 CFError.
        let code = unsafe { CFErrorGetCode(error) };
        // SAFETY: as above; this is the matching release.
        unsafe { CFRelease(error.cast()) };
        Self(Some(code))
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Something that can be a dictionary key or value.
///
/// Sealed: `raw` must return a live Core Foundation object, which only the
/// wrappers in this module can promise.
pub trait CfObject: sealed::Sealed {
    #[doc(hidden)]
    fn raw(&self) -> *const c_void;
}

macro_rules! owned {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name(ptr::NonNull<c_void>);

        impl $name {
            /// Takes ownership of a +1 reference; `None` for null.
            fn adopt(p: *const c_void) -> Option<Self> {
                ptr::NonNull::new(p.cast_mut()).map(Self)
            }
        }

        impl Drop for $name {
            fn drop(&mut self) {
                // SAFETY: `adopt` took a +1 reference that this releases.
                unsafe { CFRelease(self.0.as_ptr()) }
            }
        }

        impl sealed::Sealed for $name {}

        impl CfObject for $name {
            fn raw(&self) -> *const c_void {
                self.0.as_ptr()
            }
        }
    };
}

owned!(
    /// A mutable `CFDictionary`.
    CfDict
);
owned!(
    /// A `CFData`.
    CfData
);
owned!(
    /// A `CFNumber`.
    CfNumber
);
owned!(
    /// A `SecKey`: a public key, or a handle to a private key that stays in
    /// the enclave.
    SecKey
);

/// One of the framework's constant strings and booleans.
#[derive(Clone, Copy)]
pub enum Const {
    KeyType,
    KeyTypeEcPrimeRandom,
    KeySizeInBits,
    TokenId,
    TokenIdSecureEnclave,
    IsPermanent,
    PrivateKeyAttrs,
    KeyClass,
    KeyClassPublic,
    False,
}

impl sealed::Sealed for Const {}

impl CfObject for Const {
    fn raw(&self) -> *const c_void {
        // SAFETY: reading immutable framework constants.
        unsafe {
            match self {
                Const::KeyType => kSecAttrKeyType.cast(),
                Const::KeyTypeEcPrimeRandom => kSecAttrKeyTypeECSECPrimeRandom.cast(),
                Const::KeySizeInBits => kSecAttrKeySizeInBits.cast(),
                Const::TokenId => kSecAttrTokenID.cast(),
                Const::TokenIdSecureEnclave => kSecAttrTokenIDSecureEnclave.cast(),
                Const::IsPermanent => kSecAttrIsPermanent.cast(),
                Const::PrivateKeyAttrs => kSecPrivateKeyAttrs.cast(),
                Const::KeyClass => kSecAttrKeyClass.cast(),
                Const::KeyClassPublic => kSecAttrKeyClassPublic.cast(),
                Const::False => kCFBooleanFalse.cast(),
            }
        }
    }
}

impl CfDict {
    pub fn new() -> Option<Self> {
        // SAFETY: the callbacks are the standard retain/release set, so the
        // dictionary keeps its own references to what is stored in it.
        Self::adopt(unsafe {
            CFDictionaryCreateMutable(
                kCFAllocatorDefault,
                0,
                &kCFTypeDictionaryKeyCallBacks,
                &kCFTypeDictionaryValueCallBacks,
            )
            .cast()
        })
    }

    pub fn set(&mut self, key: Const, value: &impl CfObject) {
        // SAFETY: `self` is a live mutable dictionary; key and value are live
        // objects, which the dictionary retains.
        unsafe {
            CFDictionarySetValue(
                self.0.as_ptr() as CFMutableDictionaryRef,
                key.raw(),
                value.raw(),
            )
        }
    }
}

impl CfNumber {
    pub fn from_i32(value: i32) -> Option<Self> {
        // SAFETY: the pointer is to an `i32`, matching the SInt32 type tag.
        Self::adopt(unsafe {
            CFNumberCreate(
                kCFAllocatorDefault,
                kCFNumberSInt32Type,
                (&raw const value).cast(),
            )
            .cast()
        })
    }
}

impl CfData {
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let len = CFIndex::try_from(bytes.len()).ok()?;
        // SAFETY: `bytes` is `len` readable octets, which CFData copies.
        Self::adopt(unsafe { CFDataCreate(kCFAllocatorDefault, bytes.as_ptr(), len).cast() })
    }

    pub fn as_bytes(&self) -> &[u8] {
        let data = self.0.as_ptr() as CFDataRef;
        // SAFETY: `data` is a live CFData.
        let len = unsafe { CFDataGetLength(data) };
        // The byte pointer may be null for empty data, which a slice forbids.
        let Ok(len @ 1..) = usize::try_from(len) else {
            return &[];
        };
        // SAFETY: non-empty CFData has `len` readable octets at its byte
        // pointer, valid while `self` is borrowed.
        unsafe { core::slice::from_raw_parts(CFDataGetBytePtr(data), len) }
    }
}

impl SecKey {
    /// Generate a key pair as `parameters` describes.
    pub fn create_random(parameters: &CfDict) -> Result<Self, OsError> {
        let mut error: CFErrorRef = ptr::null_mut();
        // SAFETY: `parameters` is a live dictionary; `error` is a valid
        // out-parameter.
        let key = unsafe { SecKeyCreateRandomKey(parameters.raw().cast(), &mut error) };
        Self::adopt(key).ok_or_else(|| OsError::take(error))
    }

    /// Build a key object from its external representation.
    pub fn from_data(data: &CfData, attributes: &CfDict) -> Result<Self, OsError> {
        let mut error: CFErrorRef = ptr::null_mut();
        // SAFETY: both arguments are live objects of the expected types.
        let key =
            unsafe { SecKeyCreateWithData(data.raw().cast(), attributes.raw().cast(), &mut error) };
        Self::adopt(key).ok_or_else(|| OsError::take(error))
    }

    pub fn public_key(&self) -> Option<Self> {
        // SAFETY: `self` is a live SecKey.
        Self::adopt(unsafe { SecKeyCopyPublicKey(self.raw()) })
    }

    pub fn external_representation(&self) -> Result<CfData, OsError> {
        let mut error: CFErrorRef = ptr::null_mut();
        // SAFETY: `self` is a live SecKey.
        let data = unsafe { SecKeyCopyExternalRepresentation(self.raw(), &mut error) };
        CfData::adopt(data.cast()).ok_or_else(|| OsError::take(error))
    }

    /// ECDSA over a SHA-256 digest; the result is an X9.62 DER signature.
    pub fn sign_sha256_digest(&self, digest: &CfData) -> Result<CfData, OsError> {
        let mut error: CFErrorRef = ptr::null_mut();
        // SAFETY: `self` and `digest` are live objects of the expected types.
        let signature = unsafe {
            SecKeyCreateSignature(
                self.raw(),
                kSecKeyAlgorithmECDSASignatureDigestX962SHA256,
                digest.raw().cast(),
                &mut error,
            )
        };
        CfData::adopt(signature.cast()).ok_or_else(|| OsError::take(error))
    }

    /// Plain ECDH; the result is the shared x coordinate.
    pub fn key_exchange(&self, peer: &SecKey, parameters: &CfDict) -> Result<CfData, OsError> {
        let mut error: CFErrorRef = ptr::null_mut();
        // SAFETY: all three arguments are live objects of the expected types.
        let shared = unsafe {
            SecKeyCopyKeyExchangeResult(
                self.raw(),
                kSecKeyAlgorithmECDHKeyExchangeStandard,
                peer.raw(),
                parameters.raw().cast(),
                &mut error,
            )
        };
        CfData::adopt(shared.cast()).ok_or_else(|| OsError::take(error))
    }
}
