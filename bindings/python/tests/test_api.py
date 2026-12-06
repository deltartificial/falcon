import hashlib
import os
import unittest

import fndsa
from fndsa import BatchItem, Degree, FalconError, HashId, SigningKey, Status, VerifyingKey


class RoundTripTest(unittest.TestCase):
    def test_round_trip(self):
        for degree in Degree:
            sk, vk = fndsa.keygen(degree=degree)
            self.assertEqual((sk.degree, vk.degree), (degree, degree))
            self.assertEqual(len(bytes(vk)), degree.verifying_key_size)
            self.assertEqual(sk.verifying_key(), vk)
            signature = SigningKey(bytes(sk)).sign(b"message", b"context")
            self.assertEqual(len(signature), degree.signature_size)
            self.assertTrue(vk.verify(signature, b"message", b"context"))
            digest = hashlib.sha256(b"message").digest()
            self.assertTrue(vk.verify(sk.sign(digest, hash_id=HashId.SHA256), digest, hash_id=HashId.SHA256))
            mu = bytes(64)
            self.assertTrue(vk.verify(sk.sign(mu, hash_id=HashId.EXTERNAL_MU), mu, hash_id=HashId.EXTERNAL_MU))

    def test_keygen_encoded(self):
        seed = bytes(range(32))
        for degree in Degree:
            signing_key, verifying_key = fndsa.keygen_encoded(seed, degree)
            sk, vk = fndsa.keygen(seed, degree)
            self.assertIsInstance(signing_key, bytearray)
            self.assertEqual((bytes(signing_key), verifying_key), (bytes(sk), bytes(vk)))
        with self.assertRaises(ValueError):
            fndsa.keygen_encoded(bytes(31))

    def test_deterministic(self):
        seed, randomness = bytes(range(32)), bytes(range(40))
        first, second = fndsa.keygen(seed)[0], fndsa.keygen(seed)[0]
        self.assertEqual(bytes(first), bytes(second))
        self.assertEqual(first.sign(b"m", randomness=randomness), second.sign(b"m", randomness=randomness))


class NegativeTest(unittest.TestCase):
    def setUp(self):
        self.sk, self.vk = fndsa.keygen()
        self.signature = self.sk.sign(b"message")

    def assertStatus(self, status, function, *arguments, **keywords):
        with self.assertRaises(FalconError) as raised:
            function(*arguments, **keywords)
        self.assertEqual(raised.exception.status, status)

    def test_rejected_signatures(self):
        altered = bytearray(self.signature)
        altered[len(altered) // 2] ^= 0x10
        _, other = fndsa.keygen()
        self.assertFalse(self.vk.verify(self.signature, b"other"))
        self.assertFalse(self.vk.verify(self.signature, b"message", b"x"))
        self.assertFalse(other.verify(self.signature, b"message"))
        self.assertFalse(self.vk.verify(altered, b"message"))
        self.assertFalse(self.vk.verify(self.signature[1:], b"message"))
        self.assertFalse(self.vk.verify(b"", b"message"))

    def test_bad_arguments(self):
        long_context = bytes(256)
        self.assertStatus(Status.CONTEXT_TOO_LONG, self.vk.verify, self.signature, b"message", long_context)
        self.assertStatus(Status.INVALID_ARGUMENT, self.vk.verify, self.signature, b"message", hash_id=0x42)
        mu = HashId.EXTERNAL_MU
        self.assertStatus(Status.INVALID_MESSAGE, self.vk.verify, self.signature, b"message", hash_id=mu)
        self.assertStatus(Status.CONTEXT_TOO_LONG, self.sk.sign, b"message", long_context)
        self.assertStatus(Status.INVALID_MESSAGE, self.sk.sign, b"short", hash_id=HashId.EXTERNAL_MU)
        self.assertStatus(Status.INVALID_VERIFYING_KEY, VerifyingKey, bytes(self.vk)[1:])
        self.assertStatus(Status.INVALID_VERIFYING_KEY, VerifyingKey, bytes(Degree.FALCON_512.verifying_key_size))
        self.assertStatus(Status.INVALID_SIGNING_KEY, SigningKey, bytes(self.sk)[1:])
        bad = bytearray(bytes(self.sk))
        bad[0] ^= 0xFF
        self.assertStatus(Status.INVALID_SIGNING_KEY, SigningKey, bad)
        with self.assertRaises(ValueError):
            self.sk.sign(b"message", randomness=bytes(39))
        with self.assertRaises(ValueError):
            fndsa.keygen(bytes(31))
        with self.assertRaises(ValueError):
            fndsa.keygen(degree=256)
        with self.assertRaises(TypeError):
            self.vk.verify(self.signature, "message")
        with self.assertRaises(TypeError):
            SigningKey("key")

    def test_hash_id_out_of_range(self):
        for hash_id in (1 << 32, -(1 << 32), (1 << 64) + HashId.RAW, -1):
            self.assertStatus(Status.INVALID_ARGUMENT, self.vk.verify, self.signature, b"message", hash_id=hash_id)
            self.assertStatus(Status.INVALID_ARGUMENT, self.sk.sign, b"message", hash_id=hash_id)
            self.assertStatus(
                Status.INVALID_ARGUMENT, fndsa.verify, bytes(self.vk), self.signature, b"message", hash_id=hash_id
            )
            item = BatchItem(self.vk, self.signature, b"message", b"", hash_id)
            self.assertEqual(fndsa.verify_batch([item]), [False])
        with self.assertRaises(TypeError):
            self.vk.verify(self.signature, b"message", hash_id=0.0)
        item = BatchItem(self.vk, self.signature, b"message")
        self.assertEqual(fndsa.verify_batch([item], workers=1 << 32), [True])

    def test_one_shot_verify(self):
        self.assertTrue(fndsa.verify(bytes(self.vk), self.signature, b"message"))
        self.assertFalse(fndsa.verify(bytes(self.vk), self.signature, b"other"))
        self.assertFalse(fndsa.verify(bytes(self.vk), b"", b"message"))
        self.assertStatus(Status.INVALID_VERIFYING_KEY, fndsa.verify, bytes(self.vk)[1:], self.signature, b"message")
        self.assertStatus(Status.CONTEXT_TOO_LONG, fndsa.verify, bytes(self.vk), self.signature, b"m", bytes(256))
        with self.assertRaises(TypeError):
            fndsa.verify("key", self.signature, b"message")

    def test_cleared(self):
        with SigningKey(bytes(self.sk)) as key:
            key.sign(b"message")
        self.assertStatus(Status.NOT_DECODED, key.sign, b"message")
        self.assertEqual(bytes(key), bytes(len(bytes(self.sk))))


class BatchTest(unittest.TestCase):
    def test_batch_equals_one_by_one(self):
        items = []
        for degree in Degree:
            sk, vk = fndsa.keygen(degree=degree)
            _, other = fndsa.keygen(degree=degree)
            for index in range(4):
                context, message = bytes(index), os.urandom(10 + index)
                signature = sk.sign(message, context)
                altered = bytearray(signature)
                altered[len(altered) // 2] ^= 0x10
                items += [
                    BatchItem(vk, signature, message, context),
                    BatchItem(vk, bytes(altered), message, context),
                    BatchItem(other, signature, message, context),
                    BatchItem(vk, signature, message, b"wrong"),
                    BatchItem(vk, signature[1:], message, context),
                    BatchItem(vk, signature, message, context, HashId.EXTERNAL_MU),
                    BatchItem(vk, signature, message, bytes(256)),
                ]
        items = (items * 5)[:300]
        expected = [one_by_one(item) for item in items]
        self.assertIn(True, expected)
        self.assertIn(False, expected)
        for workers in (0, 1, 2, 7, 64):
            for count in (0, 1, 9, 100, len(items)):
                self.assertEqual(fndsa.verify_batch(items[:count], workers), expected[:count], (workers, count))
        batch = fndsa.Batch(tuple(item) for item in items)
        self.assertEqual(len(batch), len(items))
        for workers in (0, 1, 3):
            self.assertEqual(batch.verify(workers), expected)
        self.assertEqual(fndsa.Batch([]).verify(), [])
        with self.assertRaises(TypeError):
            fndsa.verify_batch([(items[0].key, "signature", b"message")])
        with self.assertRaises(TypeError):
            fndsa.verify_batch([(bytes(items[0].key), items[0].signature, b"message")])


def one_by_one(item):
    try:
        return item.key.verify(item.signature, item.message, item.context, item.hash_id)
    except FalconError:
        return False


if __name__ == "__main__":
    unittest.main()
