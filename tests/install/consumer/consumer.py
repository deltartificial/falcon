import fndsa

signing_key, verifying_key = fndsa.keygen(bytes([42] * 32), degree=512)
signature = signing_key.sign(b"message", context=b"context")
assert verifying_key.verify(signature, b"message", context=b"context")
assert not verifying_key.verify(signature, b"other", context=b"context")
print(f"python: keygen, sign and verify ok ({len(signature)} byte signature, {fndsa.__file__})")
