"""The conformance vectors of the Lean model (vectors/formal, see vectors/README.md): every
verdict of the Falcon-512 and Falcon-1024 files. An error (FalconError) is a rejection."""

import unittest
from pathlib import Path

import fndsa
from fndsa import BatchItem, Degree, FalconError, HashId, VerifyingKey

VECTORS = Path(__file__).resolve().parents[3] / "vectors" / "formal"


def field(text):
    return b"" if text == "-" else bytes.fromhex(text)


def cases(degree):
    for line in (VECTORS / f"logn{degree.logn}.txt").read_text().splitlines():
        name, verdict, _plain, _evm, _reason, code, key, signature, context, message = line.split(" ")
        yield name, verdict == "accept", HashId(int(code, 16)), field(key), field(signature), field(context), field(
            message
        )


def verdict(key, signature, context, hash_id, message):
    try:
        return fndsa.verify(key, signature, message, context, hash_id)
    except FalconError:
        return False


class FormalTest(unittest.TestCase):
    def test_formal_vectors(self):
        for degree in Degree:
            accepted = rejected = 0
            batch = []
            for name, expected, hash_id, key, signature, context, message in cases(degree):
                with self.subTest(degree=degree.name, case=name):
                    self.assertEqual(verdict(key, signature, context, hash_id, message), expected)
                try:
                    batch.append((BatchItem(VerifyingKey(key), signature, message, context, hash_id), expected, name))
                except FalconError:
                    self.assertFalse(expected, name)
                accepted += expected
                rejected += not expected
            self.assertTrue(accepted > 0 and rejected > 0)
            results = fndsa.verify_batch([item for item, _, _ in batch], workers=4)
            for (_, expected, name), result in zip(batch, results):
                self.assertEqual(result, expected, f"batch {degree.name} {name}")


if __name__ == "__main__":
    unittest.main()
