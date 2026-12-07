"""FN-DSA (Falcon, FIPS 206 draft) signatures over the C ABI of the Zig library, through ctypes.

The library is ``FALCON_LIBRARY`` when set, else the one bundled in the package, else the
``zig-out/lib`` build of the repository.
"""

from __future__ import annotations

import ctypes
import operator
import os
import sys
import threading
from array import array
from enum import IntEnum
from itertools import accumulate
from pathlib import Path
from typing import Iterable, NamedTuple, Optional, Union

__all__ = [
    "SEED_SIZE",
    "RANDOMNESS_SIZE",
    "CONTEXT_SIZE_MAX",
    "EXTERNAL_MU_SIZE",
    "Degree",
    "HashId",
    "Status",
    "FalconError",
    "SigningKey",
    "VerifyingKey",
    "BatchItem",
    "Batch",
    "keygen",
    "keygen_encoded",
    "verify",
    "verify_batch",
]

SEED_SIZE = 32
RANDOMNESS_SIZE = 40
CONTEXT_SIZE_MAX = 255
EXTERNAL_MU_SIZE = 64

_DECODED_SIGNING_KEY_SIZE = 122880
_DECODED_VERIFYING_KEY_SIZE = 4096
_KEYGEN_SCRATCH_SIZE = 49152

Bytes = Union[bytes, bytearray, memoryview]


class Degree(IntEnum):
    FALCON_512 = 512
    FALCON_1024 = 1024

    @property
    def logn(self) -> int:
        return 9 if self is Degree.FALCON_512 else 10

    @property
    def signing_key_size(self) -> int:
        return _library.falcon_signing_key_size(self.logn)

    @property
    def verifying_key_size(self) -> int:
        return _library.falcon_verifying_key_size(self.logn)

    @property
    def signature_size(self) -> int:
        return _library.falcon_signature_size(self.logn)


class HashId(IntEnum):
    """How the message is given: raw, pre-hashed with the hash named, or a 64-byte external mu."""

    RAW = 0x00
    SHA256 = 0x01
    SHA384 = 0x02
    SHA512 = 0x03
    SHA512_256 = 0x06
    SHA3_256 = 0x08
    SHA3_384 = 0x09
    SHA3_512 = 0x0A
    SHAKE128 = 0x0B
    SHAKE256 = 0x0C
    EXTERNAL_MU = 0xFE


class Status(IntEnum):
    OK = 0
    INVALID_ARGUMENT = -1
    BUFFER_LENGTH = -2
    ALIGNMENT = -3
    NOT_DECODED = -4
    INVALID_SIGNING_KEY = -5
    INVALID_VERIFYING_KEY = -6
    INVALID_SIGNATURE = -7
    CONTEXT_TOO_LONG = -8
    INVALID_MESSAGE = -9
    SIGNING_FAILED = -10
    FAULT_DETECTED = -11


class FalconError(Exception):
    """A status of the C ABI other than OK."""

    def __init__(self, status: int):
        try:
            self.status: Union[Status, int] = Status(status)
            text = self.status.name.lower().replace("_", " ")
        except ValueError:
            self.status, text = status, f"unknown status {status}"
        super().__init__(text)


def _check(status: int) -> None:
    if status != Status.OK:
        raise FalconError(status)


def _library_path() -> Path:
    if "FALCON_LIBRARY" in os.environ:
        return Path(os.environ["FALCON_LIBRARY"])
    name = {"darwin": "libfn_dsa.dylib", "win32": "fn_dsa.dll"}.get(sys.platform, "libfn_dsa.so")
    bundled = Path(__file__).with_name(name)
    if bundled.exists():
        return bundled
    return Path(__file__).resolve().parents[3] / "zig-out" / ("bin" if sys.platform == "win32" else "lib") / name


class _BatchItem(ctypes.Structure):
    _fields_ = [
        ("verifying_key", ctypes.c_char_p),
        ("verifying_key_len", ctypes.c_size_t),
        ("decoded_verifying_key", ctypes.c_void_p),
        ("signature", ctypes.c_char_p),
        ("signature_len", ctypes.c_size_t),
        ("context", ctypes.c_char_p),
        ("context_len", ctypes.c_size_t),
        ("message", ctypes.c_char_p),
        ("message_len", ctypes.c_size_t),
        ("hash_id", ctypes.c_uint32),
    ]


def _load() -> ctypes.CDLL:
    library = ctypes.CDLL(str(_library_path()))
    pointer, size, u32, status = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int
    signatures = {
        "falcon_signing_key_size": ([u32], size),
        "falcon_verifying_key_size": ([u32], size),
        "falcon_signature_size": ([u32], size),
        "falcon_keygen": ([u32, pointer, pointer, size, pointer, size, pointer, size], status),
        "falcon_signing_key_decode": ([pointer, size, pointer, size], status),
        "falcon_signing_key_clear": ([pointer, size], status),
        "falcon_signing_key_to_verifying_key": ([pointer, pointer, size], status),
        "falcon_sign": ([pointer, pointer, pointer, size, u32, pointer, size, pointer, size], status),
        "falcon_verify": ([pointer, size, pointer, size, pointer, size, u32, pointer, size], status),
        "falcon_verifying_key_decode": ([pointer, size, pointer, size], status),
        "falcon_verify_decoded": ([pointer, pointer, size, pointer, size, u32, pointer, size], status),
        "falcon_verify_batch": ([pointer, size, pointer, ctypes.c_uint], status),
    }
    for name, (arguments, result) in signatures.items():
        function = getattr(library, name)
        function.argtypes = arguments
        function.restype = result
    return library


_library = _load()


def _storage(size: int) -> ctypes.Array:
    return (ctypes.c_uint64 * (size // 8))()


def _bytes(value: Bytes, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like, not {type(value).__name__}")
    return bytes(value)


def _secret(value: Bytes, name: str) -> bytearray:
    """A copy of a secret argument that the caller can wipe (bytes() would make one it cannot)."""
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like, not {type(value).__name__}")
    return bytearray(value)


def _wipe(secret: bytearray) -> None:
    secret[:] = bytes(len(secret))


def _pointer(secret: bytearray) -> ctypes.Array:
    return (ctypes.c_char * len(secret)).from_buffer(secret)


_UINT32_MAX = 0xFFFFFFFF


def _hash_id(hash_id: int) -> int:
    value = operator.index(hash_id)
    if not 0 <= value <= _UINT32_MAX:
        raise FalconError(Status.INVALID_ARGUMENT)
    return value


def _degree_of(length: int, size: str) -> Optional[Degree]:
    return next((degree for degree in Degree if getattr(degree, size) == length), None)


class VerifyingKey:
    """A decoded verifying key; verification is thread-safe and releases the GIL."""

    def __init__(self, encoded: Bytes):
        self._encoded = _bytes(encoded, "encoded")
        degree = _degree_of(len(self._encoded), "verifying_key_size")
        if degree is None:
            raise FalconError(Status.INVALID_VERIFYING_KEY)
        self.degree = degree
        self._decoded = _storage(_DECODED_VERIFYING_KEY_SIZE)
        status = _library.falcon_verifying_key_decode(
            self._decoded, _DECODED_VERIFYING_KEY_SIZE, self._encoded, len(self._encoded)
        )
        _check(status)
        self._address = ctypes.addressof(self._decoded)

    def __bytes__(self) -> bytes:
        return self._encoded

    def __eq__(self, other: object) -> bool:
        return isinstance(other, VerifyingKey) and self._encoded == other._encoded

    def __hash__(self) -> int:
        return hash(self._encoded)

    def __repr__(self) -> str:
        return f"VerifyingKey({self.degree.name}, {self._encoded[:8].hex()}...)"

    def verify(self, signature: Bytes, message: Bytes, context: Bytes = b"", hash_id: HashId = HashId.RAW) -> bool:
        """True when the signature is valid. Raises FalconError for a bad argument (context over
        255 bytes, unknown hash id, external mu not 64 bytes)."""
        signature, message = _bytes(signature, "signature"), _bytes(message, "message")
        context = _bytes(context, "context")
        status = _library.falcon_verify_decoded(
            self._decoded, signature, len(signature), context, len(context), _hash_id(hash_id), message, len(message)
        )
        if status == Status.INVALID_SIGNATURE:
            return False
        _check(status)
        return True


class SigningKey:
    """A decoded signing key (120 KiB). Signing is thread-safe, one signature at a time per key.
    ``clear()`` (or leaving a ``with`` block) wipes it."""

    # Held by the class so that __del__ still finds them at interpreter shutdown.
    _signing_key_clear = staticmethod(_library.falcon_signing_key_clear)
    _wipe = staticmethod(_wipe)

    def __init__(self, encoded: Bytes):
        self._encoded = _secret(encoded, "encoded")
        self._lock = threading.Lock()
        self._decoded = _storage(_DECODED_SIGNING_KEY_SIZE)
        try:
            degree = _degree_of(len(self._encoded), "signing_key_size")
            if degree is None:
                raise FalconError(Status.INVALID_SIGNING_KEY)
            self.degree = degree
            status = _library.falcon_signing_key_decode(
                self._decoded, _DECODED_SIGNING_KEY_SIZE, _pointer(self._encoded), len(self._encoded)
            )
            _check(status)
        except BaseException:
            self.clear()
            raise

    def __bytes__(self) -> bytes:
        with self._lock:
            return bytes(self._encoded)

    def __repr__(self) -> str:
        return f"SigningKey({self.degree.name})"

    def __enter__(self) -> "SigningKey":
        return self

    def __exit__(self, *exception) -> None:
        self.clear()

    def __del__(self) -> None:
        if hasattr(self, "_decoded"):
            self.clear()

    def clear(self) -> None:
        """Wipe the key; signing afterwards raises FalconError(NOT_DECODED)."""
        with self._lock:
            self._signing_key_clear(self._decoded, len(self._decoded) * 8)
            self._wipe(self._encoded)

    def verifying_key(self) -> VerifyingKey:
        encoded = ctypes.create_string_buffer(self.degree.verifying_key_size)
        with self._lock:
            _check(_library.falcon_signing_key_to_verifying_key(self._decoded, encoded, len(encoded)))
        return VerifyingKey(encoded.raw)

    def sign(
        self,
        message: Bytes,
        context: Bytes = b"",
        hash_id: HashId = HashId.RAW,
        randomness: Optional[Bytes] = None,
    ) -> bytes:
        """Sign the message (raw, pre-hashed or external mu as hash_id says) under the context.
        randomness: 40 bytes, fresh for each signature; os.urandom when None."""
        message, context = _bytes(message, "message"), _bytes(context, "context")
        hash_id = _hash_id(hash_id)
        randomness = _secret(os.urandom(RANDOMNESS_SIZE) if randomness is None else randomness, "randomness")
        try:
            if len(randomness) != RANDOMNESS_SIZE:
                raise ValueError(f"randomness must be {RANDOMNESS_SIZE} bytes")
            signature = ctypes.create_string_buffer(self.degree.signature_size)
            with self._lock:
                _check(
                    _library.falcon_sign(
                        self._decoded,
                        _pointer(randomness),
                        context,
                        len(context),
                        hash_id,
                        message,
                        len(message),
                        signature,
                        len(signature),
                    )
                )
            return signature.raw
        finally:
            _wipe(randomness)


def _generate(seed: Optional[Bytes], degree: Union[Degree, int]) -> tuple[Degree, bytearray, bytes]:
    degree = Degree(degree)
    seed = _secret(os.urandom(SEED_SIZE) if seed is None else seed, "seed")
    try:
        if len(seed) != SEED_SIZE:
            raise ValueError(f"seed must be {SEED_SIZE} bytes")
        signing_key = bytearray(degree.signing_key_size)
        verifying_key = ctypes.create_string_buffer(degree.verifying_key_size)
        scratch = _storage(_KEYGEN_SCRATCH_SIZE)
        status = _library.falcon_keygen(
            degree.logn,
            _pointer(seed),
            _pointer(signing_key),
            len(signing_key),
            verifying_key,
            len(verifying_key),
            scratch,
            _KEYGEN_SCRATCH_SIZE,
        )
    finally:
        _wipe(seed)
    if status != Status.OK:
        _wipe(signing_key)
        raise FalconError(status)
    return degree, signing_key, verifying_key.raw


def keygen(
    seed: Optional[Bytes] = None, degree: Union[Degree, int] = Degree.FALCON_512
) -> tuple[SigningKey, VerifyingKey]:
    """Key pair from a 32-byte seed (os.urandom when None)."""
    _, signing_key, verifying_key = _generate(seed, degree)
    try:
        return SigningKey(signing_key), VerifyingKey(verifying_key)
    finally:
        signing_key[:] = bytes(len(signing_key))


def keygen_encoded(
    seed: Optional[Bytes] = None, degree: Union[Degree, int] = Degree.FALCON_512
) -> tuple[bytearray, bytes]:
    """The encoded keys of keygen(seed, degree), without decoding them: (signing key, verifying
    key). The signing key is a bytearray, which the caller wipes when done with it."""
    _, signing_key, verifying_key = _generate(seed, degree)
    return signing_key, verifying_key


def verify(
    verifying_key: Bytes, signature: Bytes, message: Bytes, context: Bytes = b"", hash_id: HashId = HashId.RAW
) -> bool:
    """Decode an encoded verifying key and verify, as VerifyingKey.verify."""
    verifying_key, signature = _bytes(verifying_key, "verifying_key"), _bytes(signature, "signature")
    message, context = _bytes(message, "message"), _bytes(context, "context")
    status = _library.falcon_verify(
        verifying_key,
        len(verifying_key),
        signature,
        len(signature),
        context,
        len(context),
        _hash_id(hash_id),
        message,
        len(message),
    )
    if status == Status.INVALID_SIGNATURE:
        return False
    _check(status)
    return True


class BatchItem(NamedTuple):
    key: VerifyingKey
    signature: Bytes
    message: Bytes
    context: Bytes = b""
    hash_id: HashId = HashId.RAW


_BYTES_LIKE = (bytes, bytearray, memoryview)
_ITEM_WORDS = ctypes.sizeof(_BatchItem) // 8
_PACKED_ITEMS = ctypes.sizeof(ctypes.c_void_p) == 8 and ctypes.sizeof(_BatchItem) == 80


def _address(buffer: bytes) -> int:
    return ctypes.cast(ctypes.c_char_p(buffer), ctypes.c_void_p).value or 0


def _joined(fields: tuple, name: str) -> tuple[bytes, list[int], list[int]]:
    """The fields copied end to end, with the address and length of each."""
    for field in fields:
        if not isinstance(field, _BYTES_LIKE):
            raise TypeError(f"{name} must be bytes-like, not {type(field).__name__}")
    joined = b"".join(fields)
    lengths = list(map(len, fields))
    addresses = list(accumulate(lengths, initial=_address(joined)))
    addresses.pop()
    return joined, addresses, lengths


class Batch:
    """Items prepared once for verify_batch: their signatures, messages and contexts copied into
    three buffers and the C array of items built, so that each verify() is one native call.
    The batch holds its keys; later changes to the items do not affect it."""

    def __init__(self, items: Iterable[BatchItem]):
        items = [item if type(item) is BatchItem else BatchItem(*item) for item in items]
        self._count = len(items)
        keys, signatures, messages, contexts, hash_ids = zip(*items) if items else ((),) * 5
        for key in keys:
            if not isinstance(key, VerifyingKey):
                raise TypeError(f"key must be a VerifyingKey, not {type(key).__name__}")
        self._keys = keys
        signatures, signature_addresses, signature_lengths = _joined(signatures, "signature")
        messages, message_addresses, message_lengths = _joined(messages, "message")
        contexts, context_addresses, context_lengths = _joined(contexts, "context")
        self._buffers = (signatures, messages, contexts)
        # Out of 32 bits, a hash id that no hash has: the item fails.
        hash_ids = [
            hash_id if 0 <= hash_id <= _UINT32_MAX else _UINT32_MAX for hash_id in map(operator.index, hash_ids)
        ]
        self._table = (_BatchItem * self._count)()
        if _PACKED_ITEMS and sys.byteorder == "little":
            # Columns of 64-bit words; hash_id is the low half of the last word, padding the high.
            words = memoryview(self._table).cast("B").cast("Q")
            columns = (
                [key._address for key in keys],
                signature_addresses,
                signature_lengths,
                context_addresses,
                context_lengths,
                message_addresses,
                message_lengths,
                hash_ids,
            )
            for column, values in enumerate(columns, start=2):
                words[column::_ITEM_WORDS] = array("Q", values)
        else:
            for index, slot in enumerate(self._table):
                slot.decoded_verifying_key = keys[index]._address
                slot.signature, slot.signature_len = signature_addresses[index], signature_lengths[index]
                slot.context, slot.context_len = context_addresses[index], context_lengths[index]
                slot.message, slot.message_len = message_addresses[index], message_lengths[index]
                slot.hash_id = hash_ids[index]

    def __len__(self) -> int:
        return self._count

    def verify(self, workers: int = 0) -> list[bool]:
        """For each item, whether item.key.verify(...) would return True (False for any error),
        verified on up to `workers` threads (0: one per CPU, capped at 64) with the GIL released."""
        if self._count == 0:
            return []
        results = (ctypes.c_uint8 * self._count)()
        _check(_library.falcon_verify_batch(self._table, self._count, results, min(max(workers, 0), _UINT32_MAX)))
        return [result == 1 for result in bytes(results)]


def verify_batch(items: Iterable[BatchItem], workers: int = 0) -> list[bool]:
    """For each item, whether item.key.verify(...) would return True (False for any error),
    verified on up to `workers` threads (0: one per CPU, capped at 64) with the GIL released.
    Batch(items).verify(workers) is the same; keep the Batch to verify the same items again."""
    return Batch(items).verify(workers)
