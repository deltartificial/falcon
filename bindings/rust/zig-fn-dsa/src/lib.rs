//! FN-DSA (Falcon, FIPS 206 draft) signatures over the C ABI of the Zig library.
//!
//! The degree is a type: [`Falcon512`] or [`Falcon1024`]. Keys and signatures are fixed-size
//! arrays, and nothing allocates except [`SigningKey::decode`], which boxes the 120 KiB decoded
//! signing key (feature `alloc`, on with the default `std`). Without `alloc`, decode into storage
//! of your own with [`SigningKey::decode_into`].
//!
//! ```
//! use zig_fn_dsa::{Falcon512, HashId, KeyPair, SigningKey, VerifyingKey};
//!
//! let seed = [7u8; zig_fn_dsa::SEED_SIZE]; // 32 bytes from a cryptographic RNG
//! let pair = KeyPair::<Falcon512>::generate(&seed);
//!
//! let mut signing_key = SigningKey::<Falcon512>::decode(pair.signing_key.as_bytes())?;
//! let randomness = [9u8; zig_fn_dsa::RANDOMNESS_SIZE]; // 40 fresh random bytes per signature
//! let signature = signing_key.sign(&randomness, b"context", HashId::Raw, b"message")?;
//!
//! let verifying_key = VerifyingKey::<Falcon512>::decode(pair.verifying_key.as_bytes())?;
//! verifying_key.verify(signature.as_bytes(), b"context", HashId::Raw, b"message")?;
//! # Ok::<(), zig_fn_dsa::Error>(())
//! ```
//!
//! With the `rand_core` feature, [`KeyPair::generate_with_rng`] and
//! [`SigningKey::sign_with_rng`] draw the seed and the randomness from a
//! `rand_core::CryptoRngCore`, the same bytes in the same order as the `fn-dsa` crate.

#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "alloc")]
use alloc::boxed::Box;
use core::ffi::{c_int, c_void};
use core::fmt;
use core::hash::Hash;
use core::marker::PhantomData;
use core::mem::{self, ManuallyDrop};
use core::ops::DerefMut;
use zig_fn_dsa_sys as sys;

pub use zig_fn_dsa_sys;

/// Bytes of key generation seed.
pub const SEED_SIZE: usize = sys::FALCON_SEED_SIZE;
/// Bytes of randomness per signature.
pub const RANDOMNESS_SIZE: usize = sys::FALCON_RANDOMNESS_SIZE;
/// Longest context, in bytes.
pub const CONTEXT_SIZE_MAX: usize = sys::FALCON_CONTEXT_SIZE_MAX;
/// Bytes of an external μ ([`HashId::ExternalMu`]).
pub const EXTERNAL_MU_SIZE: usize = sys::FALCON_EXTERNAL_MU_SIZE;

mod sealed {
    pub trait Sealed {}
    impl<const N: usize> Sealed for [u8; N] {}
    impl Sealed for super::Falcon512 {}
    impl Sealed for super::Falcon1024 {}
}

/// A `[u8; N]` of an encoded key or signature.
pub trait ByteArray:
    sealed::Sealed + AsRef<[u8]> + AsMut<[u8]> + Copy + fmt::Debug + Eq + Hash + Send + Sync + 'static
{
    const LENGTH: usize;
    fn zeroed() -> Self;
}

impl<const N: usize> ByteArray for [u8; N] {
    const LENGTH: usize = N;
    fn zeroed() -> Self {
        [0; N]
    }
}

/// A degree: [`Falcon512`] or [`Falcon1024`].
pub trait Degree:
    sealed::Sealed + Copy + fmt::Debug + Default + Eq + Hash + Send + Sync + 'static
{
    /// log2 of the degree.
    const LOGN: u32;
    type SigningKeyArray: ByteArray;
    type VerifyingKeyArray: ByteArray;
    type SignatureArray: ByteArray;
}

/// FN-DSA-512 (logn 9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Falcon512;

/// FN-DSA-1024 (logn 10).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Falcon1024;

impl Degree for Falcon512 {
    const LOGN: u32 = sys::FALCON_LOGN_512;
    type SigningKeyArray = [u8; sys::FALCON512_SIGNING_KEY_SIZE];
    type VerifyingKeyArray = [u8; sys::FALCON512_VERIFYING_KEY_SIZE];
    type SignatureArray = [u8; sys::FALCON512_SIGNATURE_SIZE];
}

impl Degree for Falcon1024 {
    const LOGN: u32 = sys::FALCON_LOGN_1024;
    type SigningKeyArray = [u8; sys::FALCON1024_SIGNING_KEY_SIZE];
    type VerifyingKeyArray = [u8; sys::FALCON1024_VERIFYING_KEY_SIZE];
    type SignatureArray = [u8; sys::FALCON1024_SIGNATURE_SIZE];
}

/// Errors, one per status code of the C ABI.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Error {
    InvalidArgument,
    BufferLength,
    Alignment,
    NotDecoded,
    InvalidSigningKey,
    InvalidVerifyingKey,
    /// The signature does not verify, whatever the reason (length, encoding, norm).
    InvalidSignature,
    ContextTooLong,
    /// External μ that is not 64 bytes.
    InvalidMessage,
    /// No short enough signature: the key is not usable.
    SigningFailed,
    /// The signature failed its own verification and was withheld.
    FaultDetected,
    /// A status this crate does not know.
    Unknown(i32),
}

impl Error {
    /// The error of a non-`FALCON_OK` status.
    pub fn from_status(status: c_int) -> Self {
        match status {
            sys::FALCON_ERROR_INVALID_ARGUMENT => Self::InvalidArgument,
            sys::FALCON_ERROR_BUFFER_LENGTH => Self::BufferLength,
            sys::FALCON_ERROR_ALIGNMENT => Self::Alignment,
            sys::FALCON_ERROR_NOT_DECODED => Self::NotDecoded,
            sys::FALCON_ERROR_INVALID_SIGNING_KEY => Self::InvalidSigningKey,
            sys::FALCON_ERROR_INVALID_VERIFYING_KEY => Self::InvalidVerifyingKey,
            sys::FALCON_ERROR_INVALID_SIGNATURE => Self::InvalidSignature,
            sys::FALCON_ERROR_CONTEXT_TOO_LONG => Self::ContextTooLong,
            sys::FALCON_ERROR_INVALID_MESSAGE => Self::InvalidMessage,
            sys::FALCON_ERROR_SIGNING_FAILED => Self::SigningFailed,
            sys::FALCON_ERROR_FAULT_DETECTED => Self::FaultDetected,
            other => Self::Unknown(other),
        }
    }

    /// The status code of the C ABI.
    pub fn status(self) -> c_int {
        match self {
            Self::InvalidArgument => sys::FALCON_ERROR_INVALID_ARGUMENT,
            Self::BufferLength => sys::FALCON_ERROR_BUFFER_LENGTH,
            Self::Alignment => sys::FALCON_ERROR_ALIGNMENT,
            Self::NotDecoded => sys::FALCON_ERROR_NOT_DECODED,
            Self::InvalidSigningKey => sys::FALCON_ERROR_INVALID_SIGNING_KEY,
            Self::InvalidVerifyingKey => sys::FALCON_ERROR_INVALID_VERIFYING_KEY,
            Self::InvalidSignature => sys::FALCON_ERROR_INVALID_SIGNATURE,
            Self::ContextTooLong => sys::FALCON_ERROR_CONTEXT_TOO_LONG,
            Self::InvalidMessage => sys::FALCON_ERROR_INVALID_MESSAGE,
            Self::SigningFailed => sys::FALCON_ERROR_SIGNING_FAILED,
            Self::FaultDetected => sys::FALCON_ERROR_FAULT_DETECTED,
            Self::Unknown(status) => status,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::InvalidArgument => "invalid argument",
            Self::BufferLength => "buffer of the wrong length",
            Self::Alignment => "storage not aligned",
            Self::NotDecoded => "storage holds no decoded key",
            Self::InvalidSigningKey => "invalid signing key",
            Self::InvalidVerifyingKey => "invalid verifying key",
            Self::InvalidSignature => "invalid signature",
            Self::ContextTooLong => "context over 255 bytes",
            Self::InvalidMessage => "external mu not 64 bytes",
            Self::SigningFailed => "signing failed",
            Self::FaultDetected => "fault detected, signature withheld",
            Self::Unknown(status) => return write!(f, "unknown falcon status {status}"),
        };
        f.write_str(text)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

fn check(status: c_int) -> Result<(), Error> {
    if status == sys::FALCON_OK {
        Ok(())
    } else {
        Err(Error::from_status(status))
    }
}

/// How the message is given: raw, pre-hashed by the caller (the hash named), or as external μ.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashId {
    Raw = sys::FALCON_HASH_RAW,
    Sha256 = sys::FALCON_HASH_SHA256,
    Sha384 = sys::FALCON_HASH_SHA384,
    Sha512 = sys::FALCON_HASH_SHA512,
    Sha512_256 = sys::FALCON_HASH_SHA512_256,
    Sha3_256 = sys::FALCON_HASH_SHA3_256,
    Sha3_384 = sys::FALCON_HASH_SHA3_384,
    Sha3_512 = sys::FALCON_HASH_SHA3_512,
    Shake128 = sys::FALCON_HASH_SHAKE128,
    Shake256 = sys::FALCON_HASH_SHAKE256,
    /// The message is a 64-byte μ computed by the caller.
    ExternalMu = sys::FALCON_HASH_EXTERNAL_MU,
}

impl HashId {
    pub const ALL: [HashId; 11] = [
        Self::Raw,
        Self::Sha256,
        Self::Sha384,
        Self::Sha512,
        Self::Sha512_256,
        Self::Sha3_256,
        Self::Sha3_384,
        Self::Sha3_512,
        Self::Shake128,
        Self::Shake256,
        Self::ExternalMu,
    ];

    /// The `FALCON_HASH_*` value.
    pub fn id(self) -> u32 {
        self as u32
    }

    pub fn from_id(id: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|hash| hash.id() == id)
    }
}

fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // Volatile, so that the compiler keeps the stores to memory about to be freed.
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn array_from_slice<A: ByteArray>(bytes: &[u8], error: Error) -> Result<A, Error> {
    if bytes.len() != A::LENGTH {
        return Err(error);
    }
    let mut array = A::zeroed();
    array.as_mut().copy_from_slice(bytes);
    Ok(array)
}

macro_rules! public_bytes {
    ($(#[$doc:meta])* $name:ident, $array:ident, $error:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $name<D: Degree> {
            bytes: D::$array,
        }

        impl<D: Degree> $name<D> {
            /// Encoded length in bytes.
            pub const LENGTH: usize = <D::$array as ByteArray>::LENGTH;

            pub fn from_array(bytes: D::$array) -> Self {
                Self { bytes }
            }

            /// Copies `bytes`; fails when the length is not [`Self::LENGTH`]. The content is
            /// checked only when used.
            pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
                array_from_slice(bytes, Error::$error).map(Self::from_array)
            }

            pub fn as_bytes(&self) -> &[u8] {
                self.bytes.as_ref()
            }

            pub fn as_array(&self) -> &D::$array {
                &self.bytes
            }

            pub fn into_array(self) -> D::$array {
                self.bytes
            }
        }

        impl<D: Degree> AsRef<[u8]> for $name<D> {
            fn as_ref(&self) -> &[u8] {
                self.as_bytes()
            }
        }
    };
}

public_bytes!(
    /// An encoded verifying key.
    VerifyingKeyBytes,
    VerifyingKeyArray,
    InvalidVerifyingKey
);
public_bytes!(
    /// An encoded signature.
    Signature,
    SignatureArray,
    InvalidSignature
);

/// An encoded signing key: secret, wiped on drop.
pub struct SigningKeyBytes<D: Degree> {
    bytes: D::SigningKeyArray,
}

impl<D: Degree> SigningKeyBytes<D> {
    /// Encoded length in bytes.
    pub const LENGTH: usize = <D::SigningKeyArray as ByteArray>::LENGTH;

    pub fn from_array(bytes: D::SigningKeyArray) -> Self {
        Self { bytes }
    }

    /// Copies `bytes`; fails when the length is not [`Self::LENGTH`]. The content is checked by
    /// [`SigningKey::decode`].
    pub fn from_slice(bytes: &[u8]) -> Result<Self, Error> {
        array_from_slice(bytes, Error::InvalidSigningKey).map(Self::from_array)
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl<D: Degree> Clone for SigningKeyBytes<D> {
    fn clone(&self) -> Self {
        Self { bytes: self.bytes }
    }
}

impl<D: Degree> Drop for SigningKeyBytes<D> {
    fn drop(&mut self) {
        wipe(self.bytes.as_mut());
    }
}

impl<D: Degree> fmt::Debug for SigningKeyBytes<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeyBytes").finish_non_exhaustive()
    }
}

/// Key generation scratch, wiped by the library before it returns.
#[repr(C, align(8))]
struct KeygenScratch([u8; sys::FALCON_KEYGEN_SCRATCH_SIZE]);

/// Storage of a decoded signing key (120 KiB), for either degree. It also holds the signing
/// scratch space, so signing needs `&mut`.
#[repr(C, align(8))]
pub struct SigningKeyStorage([u8; sys::FALCON_DECODED_SIGNING_KEY_SIZE]);

#[repr(C, align(8))]
#[derive(Clone)]
struct VerifyingKeyStorage([u8; sys::FALCON_DECODED_VERIFYING_KEY_SIZE]);

const _: () = {
    assert!(mem::align_of::<KeygenScratch>() >= sys::FALCON_STORAGE_ALIGNMENT);
    assert!(mem::align_of::<SigningKeyStorage>() >= sys::FALCON_STORAGE_ALIGNMENT);
    assert!(mem::align_of::<VerifyingKeyStorage>() >= sys::FALCON_STORAGE_ALIGNMENT);
};

impl SigningKeyStorage {
    pub const fn new() -> Self {
        Self([0; sys::FALCON_DECODED_SIGNING_KEY_SIZE])
    }

    /// Zeroed storage on the heap, without a 120 KiB stack temporary.
    #[cfg(feature = "alloc")]
    pub fn boxed() -> Box<Self> {
        let layout = alloc::alloc::Layout::new::<Self>();
        // SAFETY: the layout is not zero-sized, and all-zero bytes are a valid `Self`.
        unsafe {
            let pointer = alloc::alloc::alloc_zeroed(layout).cast::<Self>();
            if pointer.is_null() {
                alloc::alloc::handle_alloc_error(layout);
            }
            Box::from_raw(pointer)
        }
    }

    fn pointer(&mut self) -> *mut c_void {
        self.0.as_mut_ptr().cast()
    }
}

impl Default for SigningKeyStorage {
    fn default() -> Self {
        Self::new()
    }
}

/// A key pair from [`KeyPair::generate`].
#[derive(Clone, Debug)]
pub struct KeyPair<D: Degree> {
    pub signing_key: SigningKeyBytes<D>,
    pub verifying_key: VerifyingKeyBytes<D>,
}

impl<D: Degree> KeyPair<D> {
    /// The key pair of a 32-byte seed: the same keys as the `fn-dsa` crate given an RNG that
    /// returns these 32 bytes. Uses 48 KiB of stack.
    pub fn generate(seed: &[u8; SEED_SIZE]) -> Self {
        let mut scratch = KeygenScratch([0; sys::FALCON_KEYGEN_SCRATCH_SIZE]);
        let mut signing_key = D::SigningKeyArray::zeroed();
        let mut verifying_key = D::VerifyingKeyArray::zeroed();
        // SAFETY: every pointer is valid for its length; the scratch is aligned.
        let status = unsafe {
            sys::falcon_keygen(
                D::LOGN,
                seed.as_ptr(),
                signing_key.as_mut().as_mut_ptr(),
                D::SigningKeyArray::LENGTH,
                verifying_key.as_mut().as_mut_ptr(),
                D::VerifyingKeyArray::LENGTH,
                scratch.0.as_mut_ptr().cast(),
                sys::FALCON_KEYGEN_SCRATCH_SIZE,
            )
        };
        assert_eq!(status, sys::FALCON_OK, "falcon_keygen with valid buffers");
        Self {
            signing_key: SigningKeyBytes::from_array(signing_key),
            verifying_key: VerifyingKeyBytes::from_array(verifying_key),
        }
    }

    /// A key pair from 32 bytes of `rng`.
    #[cfg(feature = "rand_core")]
    pub fn generate_with_rng<R: rand_core::CryptoRngCore + ?Sized>(rng: &mut R) -> Self {
        let mut seed = [0u8; SEED_SIZE];
        rng.fill_bytes(&mut seed);
        let pair = Self::generate(&seed);
        wipe(&mut seed);
        pair
    }
}

/// A decoded signing key in storage `S`: `Box<SigningKeyStorage>` from [`SigningKey::decode`],
/// or any `DerefMut<Target = SigningKeyStorage>` (such as `&mut SigningKeyStorage`) from
/// [`SigningKey::decode_into`]. The storage is wiped on drop.
#[cfg(feature = "alloc")]
pub struct SigningKey<D: Degree, S: DerefMut<Target = SigningKeyStorage> = Box<SigningKeyStorage>> {
    storage: ManuallyDrop<S>,
    degree: PhantomData<D>,
}

/// A decoded signing key in storage `S`, any `DerefMut<Target = SigningKeyStorage>` (such as
/// `&mut SigningKeyStorage`) from [`SigningKey::decode_into`]. The storage is wiped on drop.
#[cfg(not(feature = "alloc"))]
pub struct SigningKey<D: Degree, S: DerefMut<Target = SigningKeyStorage>> {
    storage: ManuallyDrop<S>,
    degree: PhantomData<D>,
}

#[cfg(feature = "alloc")]
impl<D: Degree> SigningKey<D> {
    /// Checks and decodes an encoded signing key of degree `D` into boxed storage.
    pub fn decode(signing_key: &[u8]) -> Result<Self, Error> {
        Self::decode_into(SigningKeyStorage::boxed(), signing_key)
    }
}

impl<D: Degree, S: DerefMut<Target = SigningKeyStorage>> SigningKey<D, S> {
    /// Checks and decodes an encoded signing key of degree `D` into `storage`.
    pub fn decode_into(mut storage: S, signing_key: &[u8]) -> Result<Self, Error> {
        if signing_key.len() != D::SigningKeyArray::LENGTH {
            return Err(Error::InvalidSigningKey);
        }
        // SAFETY: the storage is aligned and of the full size; the key is valid for its length.
        check(unsafe {
            sys::falcon_signing_key_decode(
                storage.pointer(),
                sys::FALCON_DECODED_SIGNING_KEY_SIZE,
                signing_key.as_ptr(),
                signing_key.len(),
            )
        })?;
        Ok(Self {
            storage: ManuallyDrop::new(storage),
            degree: PhantomData,
        })
    }

    /// Signs `message` with 40 fresh random bytes. The signature is checked against the public
    /// key before it is returned ([`Error::FaultDetected`] otherwise).
    pub fn sign(
        &mut self,
        randomness: &[u8; RANDOMNESS_SIZE],
        context: &[u8],
        hash_id: HashId,
        message: &[u8],
    ) -> Result<Signature<D>, Error> {
        let mut signature = D::SignatureArray::zeroed();
        // SAFETY: the storage holds a decoded key of degree D; every slice is valid for its length.
        check(unsafe {
            sys::falcon_sign(
                self.storage.pointer(),
                randomness.as_ptr(),
                context.as_ptr(),
                context.len(),
                hash_id.id(),
                message.as_ptr(),
                message.len(),
                signature.as_mut().as_mut_ptr(),
                D::SignatureArray::LENGTH,
            )
        })?;
        Ok(Signature::from_array(signature))
    }

    /// Signs with 40 bytes of `rng`.
    #[cfg(feature = "rand_core")]
    pub fn sign_with_rng<R: rand_core::CryptoRngCore + ?Sized>(
        &mut self,
        rng: &mut R,
        context: &[u8],
        hash_id: HashId,
        message: &[u8],
    ) -> Result<Signature<D>, Error> {
        let mut randomness = [0u8; RANDOMNESS_SIZE];
        rng.fill_bytes(&mut randomness);
        let signature = self.sign(&randomness, context, hash_id, message);
        wipe(&mut randomness);
        signature
    }

    /// The encoded verifying key.
    pub fn verifying_key(&self) -> VerifyingKeyBytes<D> {
        let mut verifying_key = D::VerifyingKeyArray::zeroed();
        // SAFETY: the storage holds a decoded key of degree D; the output has its exact size.
        let status = unsafe {
            sys::falcon_signing_key_to_verifying_key(
                self.storage.0.as_ptr().cast(),
                verifying_key.as_mut().as_mut_ptr(),
                D::VerifyingKeyArray::LENGTH,
            )
        };
        assert_eq!(status, sys::FALCON_OK, "verifying key of a decoded key");
        VerifyingKeyBytes::from_array(verifying_key)
    }

    /// Wipes the key and gives the storage back.
    pub fn into_storage(self) -> S {
        let mut key = ManuallyDrop::new(self);
        key.clear();
        // SAFETY: `key` is never used or dropped again.
        unsafe { ManuallyDrop::take(&mut key.storage) }
    }

    fn clear(&mut self) {
        // SAFETY: the storage is aligned and of the full size.
        let status = unsafe {
            sys::falcon_signing_key_clear(
                self.storage.pointer(),
                sys::FALCON_DECODED_SIGNING_KEY_SIZE,
            )
        };
        debug_assert_eq!(status, sys::FALCON_OK);
    }
}

impl<D: Degree, S: DerefMut<Target = SigningKeyStorage>> Drop for SigningKey<D, S> {
    fn drop(&mut self) {
        self.clear();
        // SAFETY: dropped once, here.
        unsafe { ManuallyDrop::drop(&mut self.storage) };
    }
}

impl<D: Degree, S: DerefMut<Target = SigningKeyStorage>> fmt::Debug for SigningKey<D, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("degree", &D::default())
            .finish_non_exhaustive()
    }
}

/// A decoded verifying key (4 KiB, no allocation): decode once, verify many times, from any
/// number of threads.
#[derive(Clone)]
pub struct VerifyingKey<D: Degree> {
    storage: VerifyingKeyStorage,
    encoded: VerifyingKeyBytes<D>,
}

impl<D: Degree> VerifyingKey<D> {
    /// Checks and decodes an encoded verifying key of degree `D`.
    pub fn decode(verifying_key: &[u8]) -> Result<Self, Error> {
        let encoded = VerifyingKeyBytes::from_slice(verifying_key)?;
        let mut storage = VerifyingKeyStorage([0; sys::FALCON_DECODED_VERIFYING_KEY_SIZE]);
        // SAFETY: the storage is aligned and of the full size; the key is valid for its length.
        check(unsafe {
            sys::falcon_verifying_key_decode(
                storage.0.as_mut_ptr().cast(),
                sys::FALCON_DECODED_VERIFYING_KEY_SIZE,
                verifying_key.as_ptr(),
                verifying_key.len(),
            )
        })?;
        Ok(Self { storage, encoded })
    }

    /// `Ok` only for a valid signature; [`Error::InvalidSignature`] for any rejected one.
    pub fn verify(
        &self,
        signature: &[u8],
        context: &[u8],
        hash_id: HashId,
        message: &[u8],
    ) -> Result<(), Error> {
        // SAFETY: the storage holds a decoded key; every slice is valid for its length.
        check(unsafe {
            sys::falcon_verify_decoded(
                self.storage.0.as_ptr().cast(),
                signature.as_ptr(),
                signature.len(),
                context.as_ptr(),
                context.len(),
                hash_id.id(),
                message.as_ptr(),
                message.len(),
            )
        })
    }

    /// Whether the signature verifies; `false` for any error.
    pub fn is_valid(
        &self,
        signature: &[u8],
        context: &[u8],
        hash_id: HashId,
        message: &[u8],
    ) -> bool {
        self.verify(signature, context, hash_id, message).is_ok()
    }

    pub fn to_bytes(&self) -> VerifyingKeyBytes<D> {
        self.encoded
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.encoded.as_bytes()
    }
}

impl<D: Degree> fmt::Debug for VerifyingKey<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("VerifyingKey").field(&self.encoded).finish()
    }
}

impl<D: Degree> PartialEq for VerifyingKey<D> {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl<D: Degree> Eq for VerifyingKey<D> {}

/// One signature of a batch for [`verify_batch`]: its own key, signature, context, hash id and
/// message. Borrows everything it points to.
#[repr(transparent)]
#[derive(Clone, Copy)]
pub struct BatchItem<'a> {
    raw: sys::falcon_batch_item,
    borrowed: PhantomData<&'a [u8]>,
}

// SAFETY: a batch item only holds shared borrows of bytes and of decoded keys, which are
// `Send` and `Sync`; the library only reads through them.
unsafe impl Send for BatchItem<'_> {}
unsafe impl Sync for BatchItem<'_> {}

impl<'a> BatchItem<'a> {
    /// An item with an encoded verifying key of either degree.
    pub fn new(
        verifying_key: &'a [u8],
        signature: &'a [u8],
        context: &'a [u8],
        hash_id: HashId,
        message: &'a [u8],
    ) -> Self {
        Self::with_raw_key(
            verifying_key,
            core::ptr::null(),
            signature,
            context,
            hash_id,
            message,
        )
    }

    /// An item with a decoded verifying key.
    pub fn with_key<D: Degree>(
        verifying_key: &'a VerifyingKey<D>,
        signature: &'a [u8],
        context: &'a [u8],
        hash_id: HashId,
        message: &'a [u8],
    ) -> Self {
        let decoded = verifying_key.storage.0.as_ptr().cast();
        Self::with_raw_key(&[], decoded, signature, context, hash_id, message)
    }

    fn with_raw_key(
        verifying_key: &'a [u8],
        decoded: *const c_void,
        signature: &'a [u8],
        context: &'a [u8],
        hash_id: HashId,
        message: &'a [u8],
    ) -> Self {
        Self {
            raw: sys::falcon_batch_item {
                verifying_key: verifying_key.as_ptr(),
                verifying_key_len: verifying_key.len(),
                decoded_verifying_key: decoded,
                signature: signature.as_ptr(),
                signature_len: signature.len(),
                context: context.as_ptr(),
                context_len: context.len(),
                message: message.as_ptr(),
                message_len: message.len(),
                hash_id: hash_id.id(),
            },
            borrowed: PhantomData,
        }
    }
}

impl fmt::Debug for BatchItem<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BatchItem")
            .field("decoded", &!self.raw.decoded_verifying_key.is_null())
            .field("hash_id", &self.raw.hash_id)
            .finish_non_exhaustive()
    }
}

/// Verifies every item on up to `workers` threads (0: one per CPU, at most 64), the calling
/// thread included, and returns once all are done. `results[i]` is whether item `i` verifies,
/// exactly as one-by-one verification would say; a bad item is `false`, never an error.
/// [`Error::BufferLength`] when `results` is not as long as `items`.
pub fn verify_batch(
    items: &[BatchItem<'_>],
    results: &mut [bool],
    workers: u32,
) -> Result<(), Error> {
    if items.len() != results.len() {
        return Err(Error::BufferLength);
    }
    // SAFETY: `BatchItem` is a transparent `falcon_batch_item` whose pointers borrow live data;
    // `bool` has the layout of `u8`, and the library writes only 0 or 1.
    check(unsafe {
        sys::falcon_verify_batch(
            items.as_ptr().cast(),
            items.len(),
            results.as_mut_ptr().cast(),
            workers as core::ffi::c_uint,
        )
    })
}
