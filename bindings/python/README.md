# Python bindings

Package `fndsa` (`falcon` is taken on PyPI), pure Python over the shared library through `ctypes`:
no compiler and no dependency at install or run time.

```python
import fndsa
from fndsa import HashId

signing_key, verifying_key = fndsa.keygen(seed, degree=512)  # seed: 32 bytes, os.urandom when omitted
signature = signing_key.sign(b"message", context=b"context")   # 40 random bytes from os.urandom
verifying_key.verify(signature, b"message", context=b"context")  # True or False
signing_key.sign(digest, hash_id=HashId.SHA256, randomness=r)  # pre-hashed, explicit randomness

items = [fndsa.BatchItem(verifying_key, signature, b"message", b"context")]
fndsa.verify_batch(items, workers=0)  # [True], on every core, GIL released
batch = fndsa.Batch(items)            # prepared once: batch.verify(workers=0) is one native call
signing_bytes, verifying_bytes = fndsa.keygen_encoded(seed, degree=512)  # encoded keys, not decoded
```

`SigningKey(bytes)` and `VerifyingKey(bytes)` decode an encoded key (`bytes(key)` gives it back);
`verify` returns `False` for a signature that does not verify and raises `FalconError` (with its
`status`) for a bad argument. A signing key is wiped by `clear()`, at the end of a `with` block or
when collected. Calls release the GIL; a signing key signs one signature at a time. A `Batch`
copies the signatures, messages and contexts of its items into three buffers and builds the C
array of items once (`verify_batch` builds a `Batch` for one call); `keygen_encoded` returns the
encoded keys of `keygen` without decoding them, the signing key as a `bytearray` to wipe.

## Library

The package loads `FALCON_LIBRARY` when set, else the library bundled in the package, else the
repository's `zig-out/lib` build:

```sh
zig build -Doptimize=ReleaseFast        # at the repository root
cd bindings/python
python3 -m unittest discover -s tests   # vectors, round trips, negatives, batch
pip install .                           # setup.py runs zig build (FALCON_ZIG) and bundles the library
pip install "git+https://github.com/deltartificial/zig-fn-dsa#subdirectory=bindings/python"  # the same, from git
```

`setup.py` honours `FALCON_ZIG` (the zig binary), `FALCON_ZIG_JOBS` (zig's `-j`),
`FALCON_ZIG_TARGET` (a Zig `-Dtarget`) and `FALCON_WHEEL_PLATFORM` (the wheel's platform tag).
Wheels are `py3-none-<platform>`: no extension module, so one wheel serves every Python 3.9 or
later. Releases ship them for manylinux 2.17 x86_64 and aarch64, macOS 11.0 x86_64 and arm64 and
Windows x86_64 (`scripts/package python`). Overhead per call:
[docs/BINDINGS.md](../../docs/BINDINGS.md).
