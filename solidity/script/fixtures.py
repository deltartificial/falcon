#!/usr/bin/env python3
"""Writes test/fixtures/fndsa{512,1024}.txt from ../vectors: per known answer index 0 to 9, the
verifying key (derived from vectors/signing_keys.bin, checked against vectors/keygen.txt and
vectors/verify.txt), the known answer signature and the extra signature, with what they sign.

Line format, fields in hex ("-" when empty), separated by spaces:
    index key signature context hash_id message
twice per index: the known answer ("message" under "domain", raw for an even index and SHA3-256
pre-hashed for an odd one), then the extra signature (vectors/README.md). hash_id is 00 for a raw
message, else the pre-hash identifier (08: SHA3-256) and message is the digest.

Usage: script/fixtures.py [DIRECTORY]   (default: test/fixtures next to this script)
"""

import hashlib
import pathlib
import sys

sys.dont_write_bytecode = True
from ntt_tables import plain_twiddles  # noqa: E402

HERE = pathlib.Path(__file__).resolve().parent
VECTORS = HERE.parent.parent / "vectors"

Q = 12289
LOGN_MIN = 2
LOGNS = (9, 10)
KNOWN_ANSWERS = 10
HASHED_KEY_SIZE = 64
SHA3_256 = "08"


def degree(logn):
    return 1 << logn


def fg_bits(logn):
    return {2: 8, 3: 8, 4: 8, 5: 8, 6: 7, 7: 7, 8: 6, 9: 6}.get(logn, 5)


def signing_key_size(logn):
    return 1 + HASHED_KEY_SIZE + (fg_bits(logn) << (logn - 2)) + degree(logn)


def verifying_key_size(logn):
    return 1 + (7 << (logn - 2))


def signature_size(logn):
    shift = 10 - logn
    return (
        44
        + 3 * (256 >> shift)
        + 2 * (128 >> shift)
        + 3 * (64 >> shift)
        + 2 * (16 >> shift)
        - 2 * (2 >> shift)
        - 8 * (1 >> shift)
    )


def offset_of(size, logn, index):
    """Offset of (logn, index) in a file of every known answer in order (logn 2 to 10)."""
    return sum(KNOWN_ANSWERS * size(d) for d in range(LOGN_MIN, logn)) + index * size(logn)


def trim_decode(data, count, bits):
    """count signed values of `bits` bits, little-endian bit stream (codec.trimDecode)."""
    values, accumulator, accumulated = [], 0, 0
    for byte in data:
        accumulator |= byte << accumulated
        accumulated += 8
        while accumulated >= bits and len(values) < count:
            raw = accumulator & ((1 << bits) - 1)
            accumulator >>= bits
            accumulated -= bits
            values.append(raw - (1 << bits) if raw >> (bits - 1) else raw)
    assert len(values) == count
    return values


def ntt(values, logn, forward):
    """mq.toNttScalar with plain twiddles."""
    a = [v % Q for v in values]
    n = degree(logn)
    t = n
    for level in range(logn):
        m = 1 << level
        half = t >> 1
        start = 0
        for i in range(m):
            s = forward[i + m]
            for j in range(start, start + half):
                x = a[j + half] * s % Q
                a[j + half] = (a[j] - x) % Q
                a[j] = (a[j] + x) % Q
            start += t
        t = half
    return a


def verifying_key(signing_key, logn, forward):
    """h = g / f in NTT form (mq.divideSmallToExternal), modq-encoded after the header."""
    n = degree(logn)
    assert signing_key[0] == 0x50 + logn
    bits = fg_bits(logn)
    f = trim_decode(signing_key[1:], n, bits)
    g = trim_decode(signing_key[1 + bits * n // 8 :], n, bits)
    f_ntt, g_ntt = ntt(f, logn, forward), ntt(g, logn, forward)
    h = [gi * pow(fi, -1, Q) % Q for gi, fi in zip(g_ntt, f_ntt)]
    encoded = bytearray([logn])
    for group in range(n // 4):
        packed = sum(h[4 * group + lane] << (14 * lane) for lane in range(4))
        encoded += packed.to_bytes(8, "little")[:7]
    return bytes(encoded)


def reference_keys():
    """(logn, index) => verifying key, from keygen.txt and verify.txt."""
    keys = {}
    for name, column in (("keygen.txt", 3), ("verify.txt", 2)):
        for line in (VECTORS / name).read_text().split("\n"):
            fields = line.split()
            if len(fields) == 4:
                keys.setdefault((int(fields[0]), int(fields[1])), set()).add(bytes.fromhex(fields[column]))
    return keys


def hex_or_dash(data):
    return data.hex() if data else "-"


def lines_for(logn, forward, references):
    signing_keys = (VECTORS / "signing_keys.bin").read_bytes()
    kat_signatures = (VECTORS / "kat_signatures.bin").read_bytes()
    extra_signatures = (VECTORS / "extra_signatures.bin").read_bytes()
    lines = []
    for index in range(KNOWN_ANSWERS):
        start = offset_of(signing_key_size, logn, index)
        key = verifying_key(signing_keys[start : start + signing_key_size(logn)], logn, forward)
        assert references.get((logn, index), {key}) == {key}, "derived key differs from vectors/"
        start = offset_of(signature_size, logn, index)
        kat = kat_signatures[start : start + signature_size(logn)]
        extra = extra_signatures[start : start + signature_size(logn)]
        if index % 2 == 0:
            lines.append([index, key, kat, b"domain", "00", b"message"])
        else:
            lines.append([index, key, kat, b"domain", SHA3_256, hashlib.sha3_256(b"message").digest()])
        stream = hashlib.shake_256(b"extra" + bytes([logn, index]))
        context_size = index * 28
        message_size = 1 + index * 100 + logn
        output = stream.digest(40 + context_size + message_size)
        context = output[40 : 40 + context_size]
        message = output[40 + context_size :]
        if index % 3 == 1:
            lines.append([index, key, extra, context, SHA3_256, hashlib.sha3_256(message).digest()])
        else:
            lines.append([index, key, extra, context, "00", message])
    return "".join(
        "%d %s %s %s %s %s\n" % (index, key.hex(), signature.hex(), hex_or_dash(context), hash_id, hex_or_dash(message))
        for index, key, signature, context, hash_id, message in lines
    )


def main():
    directory = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parent / "test" / "fixtures"
    directory.mkdir(parents=True, exist_ok=True)
    forward, _ = plain_twiddles()
    references = reference_keys()
    for logn in LOGNS:
        (directory / ("fndsa%d.txt" % degree(logn))).write_text(lines_for(logn, forward, references))


if __name__ == "__main__":
    main()
