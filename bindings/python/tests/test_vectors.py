import hashlib
import unittest
from pathlib import Path

import fndsa
from fndsa import Degree, HashId, SigningKey, VerifyingKey

VECTORS = Path(__file__).resolve().parents[3] / "vectors"
VECTORS_PER_DEGREE = 10
BULK_SIGNATURES = 64


def rows(name, degree):
    lines = (VECTORS / name).read_text().split("\n")
    return [line.split(" ") for line in lines if line.split(" ")[0] == str(degree.logn)]


def shake(length, *parts):
    return hashlib.shake_256(b"".join(parts)).digest(length)


def known_answer_stream(degree, index):
    return shake(32 + 40, bytes([degree.logn]), index.to_bytes(4, "little"))


def known_answer_message(index):
    if index % 2 == 0:
        return HashId.RAW, b"message"
    return HashId.SHA3_256, hashlib.sha3_256(b"message").digest()


def tail(data, degree, index, size):
    """Item of a file of known answers for logn 2 to 10, where the two supported degrees come last."""
    end = len(data)
    if degree is Degree.FALCON_512:
        end -= VECTORS_PER_DEGREE * getattr(Degree.FALCON_1024, size)
    start = end - (VECTORS_PER_DEGREE - index) * getattr(degree, size)
    return data[start : start + getattr(degree, size)]


class VectorTest(unittest.TestCase):
    def test_keygen(self):
        for degree in Degree:
            for _, index, signing_key, verifying_key in rows("keygen.txt", degree):
                sk, vk = fndsa.keygen(known_answer_stream(degree, int(index))[:32], degree)
                self.assertEqual(bytes(sk).hex(), signing_key)
                self.assertEqual(bytes(vk).hex(), verifying_key)

    def test_verify(self):
        for degree in Degree:
            for _, index, verifying_key, signature in rows("verify.txt", degree):
                hash_id, message = known_answer_message(int(index))
                key = VerifyingKey(bytes.fromhex(verifying_key))
                self.assertTrue(key.verify(bytes.fromhex(signature), message, b"domain", hash_id))
                encoded = bytes.fromhex(verifying_key)
                self.assertTrue(fndsa.verify(encoded, bytes.fromhex(signature), message, b"domain", hash_id))
                self.assertFalse(key.verify(bytes.fromhex(signature), b"other", b"domain", hash_id))

    def test_known_answers(self):
        signing_keys = (VECTORS / "signing_keys.bin").read_bytes()
        signatures = (VECTORS / "kat_signatures.bin").read_bytes()
        extras = (VECTORS / "extra_signatures.bin").read_bytes()
        for degree in Degree:
            for _, index, digest in rows("kat.txt", degree):
                index = int(index)
                stream = known_answer_stream(degree, index)
                sk, vk = fndsa.keygen(stream[:32], degree)
                self.assertEqual(bytes(sk), tail(signing_keys, degree, index, "signing_key_size"))
                hash_id, message = known_answer_message(index)
                signature = sk.sign(message, b"domain", hash_id, stream[32:])
                self.assertEqual(signature, tail(signatures, degree, index, "signature_size"))
                self.assertEqual(hashlib.sha3_256(bytes(sk) + bytes(vk) + signature).hexdigest(), digest)
                self.assertEqual(extra_signature(sk, index), tail(extras, degree, index, "signature_size"))

    def test_bulk(self):
        for degree in Degree:
            sk, _ = fndsa.keygen(known_answer_stream(degree, 0)[:32], degree)
            signatures = b""
            for counter in range(BULK_SIGNATURES):
                counter_bytes = counter.to_bytes(4, "little")
                randomness = shake(40, b"bulk", bytes([degree.logn]), counter_bytes)
                signatures += sk.sign(b"bulk message " + counter_bytes, randomness=randomness)
            self.assertEqual(hashlib.sha3_256(signatures).hexdigest(), rows("bulk.txt", degree)[0][1])


def extra_signature(key: SigningKey, index):
    logn = key.degree.logn
    context_length, message_length = index * 28, 1 + index * 100 + logn
    stream = shake(40 + context_length + message_length, b"extra", bytes([logn, index]))
    randomness, context, message = stream[:40], stream[40 : 40 + context_length], stream[40 + context_length :]
    if index % 3 == 1:
        return key.sign(hashlib.sha3_256(message).digest(), context, HashId.SHA3_256, randomness)
    return key.sign(message, context, HashId.RAW, randomness)


if __name__ == "__main__":
    unittest.main()
