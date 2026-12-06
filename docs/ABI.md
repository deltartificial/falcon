# C ABI

`zig build` installs `zig-out/lib/libfn_dsa.a`, the shared library (`libfn_dsa.so` or
`libfn_dsa.dylib`) and `zig-out/include/fn_dsa.h`; on Windows, `lib/fn_dsa_static.lib`, the DLL
in `bin/` and its import library `lib/fn_dsa.lib`. The header is C99 and C++ (`extern "C"`), and
needs only `stdint.h` and `stddef.h`. The libraries export the `falcon_` functions of
`tests/ffi/symbols.txt` and nothing else (on macOS, plus the weak `_mh_execute_header` placeholder
of Zig's standard library, which the final link replaces). They link against libc and need
nothing beyond its memory functions and, for `falcon_verify_batch`, `pthread_create` and
`pthread_join`: the workers are pthreads, safe inside any libc process.

`zig build wasm` builds the same functions except `falcon_verify_batch` for wasm32-freestanding
(single-threaded, simd128) into `zig-out/wasm/fn_dsa.wasm`. It imports nothing and exports its
`memory` and `__heap_base`: the caller places every buffer above `__heap_base` and grows the
memory as needed. Bindings: [bindings/](../bindings).

## Functions

Degrees are passed as `logn`: `FALCON_LOGN_512` (9) or `FALCON_LOGN_1024` (10). Toy degrees are
rejected everywhere, including in key encodings.

| Function | Does |
| --- | --- |
| `falcon_signing_key_size(logn)`, `falcon_verifying_key_size`, `falcon_signature_size` | Encoded size, 0 for an unsupported `logn` |
| `falcon_keygen(logn, seed, sk, sk_len, vk, vk_len, scratch, scratch_len)` | Key pair from a 32-byte seed |
| `falcon_signing_key_decode(storage, storage_len, sk, sk_len)` | Check and decode a signing key into storage |
| `falcon_signing_key_clear(storage, storage_len)` | Wipe decoded signing key storage |
| `falcon_signing_key_to_verifying_key(storage, vk, vk_len)` | Encoded verifying key of a decoded signing key |
| `falcon_sign(storage, randomness, context, context_len, hash_id, message, message_len, sig, sig_len)` | Sign with 40 random bytes |
| `falcon_verify(vk, vk_len, sig, sig_len, context, context_len, hash_id, message, message_len)` | Decode the key and verify |
| `falcon_verifying_key_decode(storage, storage_len, vk, vk_len)` | Decode a verifying key once |
| `falcon_verify_decoded(storage, sig, sig_len, context, context_len, hash_id, message, message_len)` | Verify with a decoded key |
| `falcon_verify_batch(items, count, results, workers)` | Verify `count` items on up to `workers` threads |

`hash_id` is `FALCON_HASH_RAW` for a raw message, `FALCON_HASH_SHA256` to `FALCON_HASH_SHAKE256`
for a message pre-hashed by the caller (its value is the last byte of the hash's NIST OID), or
`FALCON_HASH_EXTERNAL_MU` for a 64-byte μ computed by the caller. The context is at most 255
bytes.

## Batches

`falcon_verify_batch` checks many independent signatures, each with its own key, context, hash id
and message, as a node checks every signature of a block. A `falcon_batch_item` holds pointers and
lengths, the `hash_id`, and an optional `decoded_verifying_key` (storage from
`falcon_verifying_key_decode`) used instead of the encoded key when not NULL. `results[i]` is 1
when `falcon_verify` (or `falcon_verify_decoded`) of item `i` would return `FALCON_OK`, and 0 for
any other status: a bad item never fails the call. The results do not depend on the worker count,
the order of the items or the run. The call returns `FALCON_ERROR_INVALID_ARGUMENT` only when
`items` or `results` is NULL with a non-zero `count`; a `count` of 0 does nothing.

`workers` 0 means one per logical CPU; the count is capped at 64 and at one worker per 4 items, and
batches under 8 items run on the calling thread alone (threads pay off from about 8 Falcon-512
items). The calling thread is one of the workers; the others are threads spawned for the call
with their own 1 MiB stacks, mapped for the call and released at the join; nothing else is
allocated. If a thread cannot be
spawned the call goes on with fewer, with the same results.

## Buffers

Every buffer belongs to the caller; the library keeps no pointer after a call returns, never
allocates and has no randomness source.

- Sizes of keys and signatures: `FALCON512_*` and `FALCON1024_*` constants or the size functions.
  Output buffers must have exactly the encoded size.
- Storage for a decoded signing key (`FALCON_DECODED_SIGNING_KEY_SIZE`, 120 KiB), a decoded
  verifying key (`FALCON_DECODED_VERIFYING_KEY_SIZE`) and key generation scratch
  (`FALCON_KEYGEN_SCRATCH_SIZE`) is at least that size and aligned to `FALCON_STORAGE_ALIGNMENT`
  (8; `malloc` is enough). A decoded key holds no pointer and may be copied byte for byte.
- A pointer may be NULL only with a length of 0.
- Output buffers must not overlap any other buffer of the same call: `falcon_sign` writes rejected
  attempts into the signature before the final one, and zeroes it on error.
- The key generation scratch holds the secret key while it runs and is wiped before returning. A
  decoded signing key is secret: wipe it with `falcon_signing_key_clear`. A failed decode wipes it.

## Status codes

`FALCON_OK` (0) or a negative code:

| Code | Meaning |
| --- | --- |
| `FALCON_ERROR_INVALID_ARGUMENT` | NULL pointer with a non-zero length, unsupported `logn` or `hash_id` |
| `FALCON_ERROR_BUFFER_LENGTH` | Output buffer, storage or scratch of the wrong size |
| `FALCON_ERROR_ALIGNMENT` | Storage or scratch not aligned |
| `FALCON_ERROR_NOT_DECODED` | Storage holds no decoded key (never decoded, cleared, or a failed decode) |
| `FALCON_ERROR_INVALID_SIGNING_KEY` | Signing key of the wrong length or that fails its checks |
| `FALCON_ERROR_INVALID_VERIFYING_KEY` | Verifying key of the wrong length or badly encoded |
| `FALCON_ERROR_INVALID_SIGNATURE` | The signature does not verify, whatever the reason (length, encoding, norm) |
| `FALCON_ERROR_CONTEXT_TOO_LONG` | Context over 255 bytes |
| `FALCON_ERROR_INVALID_MESSAGE` | External μ that is not 64 bytes |
| `FALCON_ERROR_SIGNING_FAILED` | No short enough signature in 27 attempts: the key is not usable |
| `FALCON_ERROR_FAULT_DETECTED` | The signature failed its own verification and was withheld |

Verification returns `FALCON_OK` only for a valid signature: malformed inputs about the key or the
arguments get their own code, and every rejected signature is `FALCON_ERROR_INVALID_SIGNATURE`.
Bad input gives a status, never a crash, as long as each pointer is valid for its length.

## Threads

A decoded signing key carries the signing scratch space: one thread at a time per storage, or one
storage per thread. Verification only reads its inputs: `falcon_verify` and `falcon_verify_decoded`
may run on any number of threads at once, sharing a decoded verifying key.
`falcon_verify_batch` blocks until every item is verified and every thread it spawned has exited;
it is reentrant and may run on several threads at once over shared items and decoded keys, with
distinct `results`. Items and everything they point to must not change during the call. A failed
internal assertion in a worker aborts the process, as it would on the calling thread.

## Floating point

Signing and key generation compute in `double` and assume the default floating-point environment:
round to nearest even, with denormals neither flushed to zero nor treated as zero. A process that
changes the rounding mode or enables flush-to-zero (`MXCSR` on x86_64, `FPCR` on aarch64) must
restore the default around these calls. Verification uses integers only.

## Hardening

Every signature is verified against the key's public half before `falcon_sign` returns. A
signature that does not verify is zeroed and the call returns `FALCON_ERROR_FAULT_DETECTED`
([HARDENING.md](HARDENING.md)). On any error `falcon_sign` zeroes a signature buffer of the right
length.

## Stability

None before FIPS 206 is final: names, sizes, codes and encodings may change. The storage sizes
leave room for the library to grow without changing them.
