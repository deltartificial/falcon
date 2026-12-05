"""The Python harness of docs/BENCH.md: the ctypes package of bindings/python. Key generation
returns the encoded keys (keygen_encoded); batch verification verifies a Batch prepared once."""

import struct
import sys
from pathlib import Path
from time import perf_counter_ns

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "bindings" / "python"))

import fndsa  # noqa: E402

KEYGEN_BATCH = 1
SIGN_BATCH = 16
VERIFY_BATCH = 128
BATCH_ITEMS = 512
MESSAGE = b"message"


def fail(what):
    print(f"bench-python: {what}", file=sys.stderr)
    sys.exit(1)


def parse(arguments):
    config = {"logns": [9, 10], "iterations": 30, "warmup": 3, "threads": 0}
    if len(arguments) % 2:
        fail("missing argument value")
    for name, value in zip(arguments[::2], arguments[1::2]):
        if name == "--params":
            choices = {"512": [9], "1024": [10], "all": [9, 10]}
            if value not in choices:
                fail("--params is 512, 1024 or all")
            config["logns"] = choices[value]
        elif name in ("--iterations", "--warmup", "--threads"):
            config[name[2:]] = int(value)
        else:
            fail(f"unknown argument {name}")
    if config["iterations"] < 1:
        fail("--iterations is at least 1")
    return config


def counter_bytes(size, counter):
    return struct.pack("<Q", counter) + bytes(size - 8)


def fnv1a(data):
    state = 0x811C9DC5
    for byte in data:
        state = ((state ^ byte) * 0x01000193) & 0xFFFFFFFF
    return state


def emit(config, op, logn, batch, threads, samples, check=None):
    samples.sort()
    count = len(samples)
    middle = samples[count // 2] if count % 2 else (samples[count // 2 - 1] + samples[count // 2]) / 2
    median = middle / batch
    line = (
        f'{{"lang":"python","op":"{op}","logn":{logn},"iterations":{config["iterations"]},"batch":{batch},'
        f'"threads":{threads},"median_ns":{median:.1f},"min_ns":{samples[0] / batch:.1f},"ops_per_s":{1e9 / median:.1f}'
    )
    if check is not None:
        line += f',"check":"{check:08x}"'
    print(line + "}", flush=True)


def sample(config, body):
    samples = []
    for index in range(config["warmup"] + config["iterations"]):
        elapsed = body()
        if index >= config["warmup"]:
            samples.append(elapsed)
    return samples


def run(config, logn):
    degree = fndsa.Degree(1 << logn)
    signing_key, verifying_key = fndsa.keygen(bytes(range(32)), degree)
    reference = signing_key.sign(MESSAGE, randomness=counter_bytes(40, 0))
    if not verifying_key.verify(reference, MESSAGE):
        fail("reference signature")

    counter = [0]

    def keygen():
        start = perf_counter_ns()
        for _ in range(KEYGEN_BATCH):
            fndsa.keygen_encoded(counter_bytes(32, counter[0]), degree)
            counter[0] += 1
        return perf_counter_ns() - start

    emit(config, "keygen", logn, KEYGEN_BATCH, 1, sample(config, keygen))

    counter[0] = 0

    def sign():
        start = perf_counter_ns()
        for _ in range(SIGN_BATCH):
            signature = signing_key.sign(MESSAGE, randomness=counter_bytes(40, counter[0]))
            counter[0] += 1
        elapsed = perf_counter_ns() - start
        if not verifying_key.verify(signature, MESSAGE):
            fail("sign")
        return elapsed

    emit(config, "sign", logn, SIGN_BATCH, 1, sample(config, sign), fnv1a(reference))

    def verify():
        start = perf_counter_ns()
        for _ in range(VERIFY_BATCH):
            if not verifying_key.verify(reference, MESSAGE):
                fail("verify")
        return perf_counter_ns() - start

    emit(config, "verify", logn, VERIFY_BATCH, 1, sample(config, verify))

    items = []
    for index in range(BATCH_ITEMS):
        message = counter_bytes(8, index)
        signature = signing_key.sign(message, randomness=counter_bytes(40, index))
        items.append(fndsa.BatchItem(verifying_key, signature, message))
    prepared = fndsa.Batch(items)

    def batch():
        start = perf_counter_ns()
        results = prepared.verify(workers=config["threads"])
        elapsed = perf_counter_ns() - start
        if not all(results):
            fail("batch-verify")
        return elapsed

    emit(config, "batch-verify", logn, BATCH_ITEMS, config["threads"], sample(config, batch))


def main():
    config = parse(sys.argv[1:])
    for logn in config["logns"]:
        run(config, logn)


if __name__ == "__main__":
    main()
