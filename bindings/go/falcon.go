// Package fndsa provides FN-DSA (Falcon, FIPS 206 draft) signatures over the C ABI of the Zig
// library.
//
// Keys and signatures are byte-identical to the fn-dsa reference given the same seed and
// randomness. The library holds no randomness source: GenerateKey takes a 32-byte seed and
// SigningKey.Sign 40 bytes of fresh randomness; Signer draws them from crypto/rand.
package fndsa

// #include <fn_dsa.h>
import "C"

import (
	"math"
	"runtime"
	"strconv"
	"sync"
	"unsafe"
)

const (
	// SeedSize is the length of a key generation seed.
	SeedSize = C.FALCON_SEED_SIZE
	// RandomnessSize is the length of the randomness of one signature.
	RandomnessSize = C.FALCON_RANDOMNESS_SIZE
	// ContextSizeMax is the length of the longest context.
	ContextSizeMax = C.FALCON_CONTEXT_SIZE_MAX
	// ExternalMuSize is the length of an external μ (HashExternalMu).
	ExternalMuSize = C.FALCON_EXTERNAL_MU_SIZE
)

// Degree is FN-DSA-512 or FN-DSA-1024.
type Degree int

const (
	Falcon512  Degree = 512
	Falcon1024 Degree = 1024
)

func (d Degree) logn() C.uint32_t {
	switch d {
	case Falcon512:
		return C.FALCON_LOGN_512
	case Falcon1024:
		return C.FALCON_LOGN_1024
	}
	return 0
}

// SigningKeySize is the length of an encoded signing key, 0 for an unsupported degree.
func (d Degree) SigningKeySize() int { return int(C.falcon_signing_key_size(d.logn())) }

// VerifyingKeySize is the length of an encoded verifying key, 0 for an unsupported degree.
func (d Degree) VerifyingKeySize() int { return int(C.falcon_verifying_key_size(d.logn())) }

// SignatureSize is the length of a signature, 0 for an unsupported degree.
func (d Degree) SignatureSize() int { return int(C.falcon_signature_size(d.logn())) }

func degreeOf(length int, size func(Degree) int) (Degree, bool) {
	for _, d := range []Degree{Falcon512, Falcon1024} {
		if size(d) == length {
			return d, true
		}
	}
	return 0, false
}

// HashID says how the message is given: raw, pre-hashed by the caller with the hash named, or as
// a 64-byte external μ.
type HashID uint32

const (
	HashRaw        HashID = C.FALCON_HASH_RAW
	HashSHA256     HashID = C.FALCON_HASH_SHA256
	HashSHA384     HashID = C.FALCON_HASH_SHA384
	HashSHA512     HashID = C.FALCON_HASH_SHA512
	HashSHA512_256 HashID = C.FALCON_HASH_SHA512_256
	HashSHA3_256   HashID = C.FALCON_HASH_SHA3_256
	HashSHA3_384   HashID = C.FALCON_HASH_SHA3_384
	HashSHA3_512   HashID = C.FALCON_HASH_SHA3_512
	HashSHAKE128   HashID = C.FALCON_HASH_SHAKE128
	HashSHAKE256   HashID = C.FALCON_HASH_SHAKE256
	HashExternalMu HashID = C.FALCON_HASH_EXTERNAL_MU
)

// Error is a status code of the C ABI.
type Error int

const (
	ErrInvalidArgument     Error = C.FALCON_ERROR_INVALID_ARGUMENT
	ErrBufferLength        Error = C.FALCON_ERROR_BUFFER_LENGTH
	ErrAlignment           Error = C.FALCON_ERROR_ALIGNMENT
	ErrNotDecoded          Error = C.FALCON_ERROR_NOT_DECODED
	ErrInvalidSigningKey   Error = C.FALCON_ERROR_INVALID_SIGNING_KEY
	ErrInvalidVerifyingKey Error = C.FALCON_ERROR_INVALID_VERIFYING_KEY
	// ErrInvalidSignature: the signature does not verify, whatever the reason.
	ErrInvalidSignature Error = C.FALCON_ERROR_INVALID_SIGNATURE
	ErrContextTooLong   Error = C.FALCON_ERROR_CONTEXT_TOO_LONG
	// ErrInvalidMessage: an external μ that is not 64 bytes.
	ErrInvalidMessage Error = C.FALCON_ERROR_INVALID_MESSAGE
	// ErrSigningFailed: no short enough signature, the key is not usable.
	ErrSigningFailed Error = C.FALCON_ERROR_SIGNING_FAILED
	// ErrFaultDetected: the signature failed its own verification and was withheld.
	ErrFaultDetected Error = C.FALCON_ERROR_FAULT_DETECTED
)

var errorText = map[Error]string{
	ErrInvalidArgument:     "invalid argument",
	ErrBufferLength:        "buffer of the wrong length",
	ErrAlignment:           "storage not aligned",
	ErrNotDecoded:          "storage holds no decoded key",
	ErrInvalidSigningKey:   "invalid signing key",
	ErrInvalidVerifyingKey: "invalid verifying key",
	ErrInvalidSignature:    "invalid signature",
	ErrContextTooLong:      "context over 255 bytes",
	ErrInvalidMessage:      "external mu not 64 bytes",
	ErrSigningFailed:       "signing failed",
	ErrFaultDetected:       "fault detected, signature withheld",
}

func (e Error) Error() string {
	if text, ok := errorText[e]; ok {
		return "falcon: " + text
	}
	return "falcon: unknown status " + strconv.Itoa(int(e))
}

func check(status C.int) error {
	if status == C.FALCON_OK {
		return nil
	}
	return Error(status)
}

func bytePointer(bytes []byte) *C.uint8_t {
	if len(bytes) == 0 {
		return nil
	}
	return (*C.uint8_t)(unsafe.Pointer(&bytes[0]))
}

// storage is caller memory for a decoded key, 8-byte aligned and free of Go pointers.
func storage(size int) []uint64 { return make([]uint64, size/8) }

func storagePointer(words []uint64) unsafe.Pointer { return unsafe.Pointer(&words[0]) }

func storageLength(words []uint64) C.size_t { return C.size_t(len(words) * 8) }

// Signature is an encoded signature.
type Signature []byte

// GenerateKey derives a key pair from a 32-byte seed, which must come from a cryptographic
// random source.
func GenerateKey(degree Degree, seed [SeedSize]byte) (*SigningKey, *VerifyingKey, error) {
	signingKey, verifyingKey, err := GenerateKeyEncoded(degree, seed)
	if err != nil {
		return nil, nil, err
	}
	sk, err := NewSigningKey(signingKey)
	clear(signingKey)
	if err != nil {
		return nil, nil, err
	}
	vk, err := NewVerifyingKey(verifyingKey)
	if err != nil {
		sk.Destroy()
		return nil, nil, err
	}
	return sk, vk, nil
}

// GenerateKeyEncoded is GenerateKey returning the encoded keys, not decoded. The caller wipes
// signingKey (clear) when done with it.
func GenerateKeyEncoded(degree Degree, seed [SeedSize]byte) (signingKey, verifyingKey []byte, err error) {
	if degree.logn() == 0 {
		return nil, nil, ErrInvalidArgument
	}
	signingKey = make([]byte, degree.SigningKeySize())
	verifyingKey = make([]byte, degree.VerifyingKeySize())
	scratch := storage(C.FALCON_KEYGEN_SCRATCH_SIZE)
	status := C.falcon_keygen(degree.logn(), (*C.uint8_t)(unsafe.Pointer(&seed[0])),
		bytePointer(signingKey), C.size_t(len(signingKey)),
		bytePointer(verifyingKey), C.size_t(len(verifyingKey)),
		storagePointer(scratch), storageLength(scratch))
	if err := check(status); err != nil {
		clear(signingKey)
		return nil, nil, err
	}
	return signingKey, verifyingKey, nil
}

// SigningKey is a decoded signing key. Sign is safe for concurrent use; signatures with one key
// are serialized.
type SigningKey struct {
	degree  Degree
	encoded []byte
	mutex   sync.Mutex
	decoded []uint64
}

// NewSigningKey checks and decodes an encoded signing key.
func NewSigningKey(encoded []byte) (*SigningKey, error) {
	degree, ok := degreeOf(len(encoded), Degree.SigningKeySize)
	if !ok {
		return nil, ErrInvalidSigningKey
	}
	key := &SigningKey{
		degree:  degree,
		encoded: append([]byte(nil), encoded...),
		decoded: storage(C.FALCON_DECODED_SIGNING_KEY_SIZE),
	}
	status := C.falcon_signing_key_decode(storagePointer(key.decoded), storageLength(key.decoded),
		bytePointer(key.encoded), C.size_t(len(key.encoded)))
	if err := check(status); err != nil {
		clear(key.encoded)
		return nil, err
	}
	runtime.AddCleanup(key, func(secret []byte) { clear(secret) }, key.encoded)
	runtime.AddCleanup(key, func(words []uint64) { clear(words) }, key.decoded)
	return key, nil
}

// Degree is the degree of the key.
func (k *SigningKey) Degree() Degree { return k.degree }

// Bytes is a copy of the encoded key, zeros after Destroy.
func (k *SigningKey) Bytes() []byte {
	k.mutex.Lock()
	defer k.mutex.Unlock()
	return append([]byte(nil), k.encoded...)
}

// VerifyingKey is the public half of the key. It panics with ErrNotDecoded after Destroy.
func (k *SigningKey) VerifyingKey() *VerifyingKey {
	k.mutex.Lock()
	defer k.mutex.Unlock()
	encoded := make([]byte, k.degree.VerifyingKeySize())
	status := C.falcon_signing_key_to_verifying_key(storagePointer(k.decoded),
		bytePointer(encoded), C.size_t(len(encoded)))
	if err := check(status); err != nil {
		panic(err)
	}
	key, err := NewVerifyingKey(encoded)
	if err != nil {
		panic(err)
	}
	return key
}

// Sign signs message, given as hashID says, under context with 40 bytes of fresh randomness.
func (k *SigningKey) Sign(randomness [RandomnessSize]byte, context []byte, hashID HashID, message []byte) (Signature, error) {
	defer clear(randomness[:])
	signature := make(Signature, k.degree.SignatureSize())
	k.mutex.Lock()
	defer k.mutex.Unlock()
	status := C.falcon_sign(storagePointer(k.decoded), (*C.uint8_t)(unsafe.Pointer(&randomness[0])),
		bytePointer(context), C.size_t(len(context)), C.uint32_t(hashID),
		bytePointer(message), C.size_t(len(message)),
		bytePointer(signature), C.size_t(len(signature)))
	if err := check(status); err != nil {
		return nil, err
	}
	return signature, nil
}

// Destroy wipes the key. Sign fails afterwards with ErrNotDecoded, and VerifyingKey panics with it.
func (k *SigningKey) Destroy() {
	k.mutex.Lock()
	defer k.mutex.Unlock()
	C.falcon_signing_key_clear(storagePointer(k.decoded), storageLength(k.decoded))
	clear(k.encoded)
}

// VerifyingKey is a decoded verifying key, safe for concurrent use.
type VerifyingKey struct {
	degree  Degree
	encoded []byte
	decoded []uint64
}

// NewVerifyingKey decodes an encoded verifying key.
func NewVerifyingKey(encoded []byte) (*VerifyingKey, error) {
	degree, ok := degreeOf(len(encoded), Degree.VerifyingKeySize)
	if !ok {
		return nil, ErrInvalidVerifyingKey
	}
	key := &VerifyingKey{
		degree:  degree,
		encoded: append([]byte(nil), encoded...),
		decoded: storage(C.FALCON_DECODED_VERIFYING_KEY_SIZE),
	}
	status := C.falcon_verifying_key_decode(storagePointer(key.decoded), storageLength(key.decoded),
		bytePointer(key.encoded), C.size_t(len(key.encoded)))
	if err := check(status); err != nil {
		return nil, err
	}
	return key, nil
}

// Degree is the degree of the key.
func (k *VerifyingKey) Degree() Degree { return k.degree }

// Bytes is a copy of the encoded key.
func (k *VerifyingKey) Bytes() []byte { return append([]byte(nil), k.encoded...) }

// Equal reports whether k and other encode the same key.
func (k *VerifyingKey) Equal(other *VerifyingKey) bool {
	return other != nil && string(k.encoded) == string(other.encoded)
}

// Verify returns nil when signature is valid for message under context, ErrInvalidSignature when
// it is not, and another Error for a bad argument.
func (k *VerifyingKey) Verify(signature []byte, context []byte, hashID HashID, message []byte) error {
	return check(C.falcon_verify_decoded(storagePointer(k.decoded),
		bytePointer(signature), C.size_t(len(signature)),
		bytePointer(context), C.size_t(len(context)), C.uint32_t(hashID),
		bytePointer(message), C.size_t(len(message))))
}

// Verify decodes an encoded verifying key and verifies signature with it, as
// VerifyingKey.Verify.
func Verify(verifyingKey, signature, context []byte, hashID HashID, message []byte) error {
	return check(C.falcon_verify(bytePointer(verifyingKey), C.size_t(len(verifyingKey)),
		bytePointer(signature), C.size_t(len(signature)),
		bytePointer(context), C.size_t(len(context)), C.uint32_t(hashID),
		bytePointer(message), C.size_t(len(message))))
}

// BatchItem is one signature of a batch, with its own key, context, hash and message.
type BatchItem struct {
	Key       *VerifyingKey
	Signature []byte
	Context   []byte
	HashID    HashID
	Message   []byte
}

// VerifyBatch verifies items on up to workers threads (0: one per CPU, capped at 64) and reports,
// for each item, whether Key.Verify would return nil (false for a nil or zero Key).
func VerifyBatch(items []BatchItem, workers int) []bool {
	valid := make([]bool, len(items))
	if len(items) == 0 {
		return valid
	}
	var pinner runtime.Pinner
	defer pinner.Unpin()
	pin := func(bytes []byte) *C.uint8_t {
		if len(bytes) > 0 {
			pinner.Pin(&bytes[0])
		}
		return bytePointer(bytes)
	}
	native := make([]C.falcon_batch_item, len(items))
	for i, item := range items {
		var decoded unsafe.Pointer
		if item.Key != nil && len(item.Key.decoded) > 0 {
			pinner.Pin(&item.Key.decoded[0])
			decoded = storagePointer(item.Key.decoded)
		}
		native[i] = C.falcon_batch_item{
			decoded_verifying_key: decoded,
			signature:             pin(item.Signature),
			signature_len:         C.size_t(len(item.Signature)),
			context:               pin(item.Context),
			context_len:           C.size_t(len(item.Context)),
			message:               pin(item.Message),
			message_len:           C.size_t(len(item.Message)),
			hash_id:               C.uint32_t(item.HashID),
		}
	}
	results := make([]C.uint8_t, len(items))
	threads := C.uint(math.MaxUint32)
	if workers = max(workers, 0); uint64(workers) < math.MaxUint32 {
		threads = C.uint(workers)
	}
	if err := check(C.falcon_verify_batch(&native[0], C.size_t(len(native)), &results[0], threads)); err != nil {
		panic(err)
	}
	for i, result := range results {
		valid[i] = result == 1
	}
	return valid
}
