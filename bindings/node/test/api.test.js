import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';

import {
  FalconError, HashId, SigningKey, Signer, Status, Verifier, VerifyingKey, init, keygen, keygenEncoded, sizes,
} from '../falcon.js';

await init();

const rejects = (status, fn) => assert.throws(fn, (error) => error instanceof FalconError && error.status === status);

for (const degree of [512, 1024]) {
  test(`round trip ${degree}`, () => {
    const { signingKey, verifyingKey } = keygen(degree);
    assert.equal(signingKey.degree, degree);
    assert.equal(verifyingKey.bytes.length, sizes(degree).verifyingKey);
    assert.deepEqual(signingKey.verifyingKey().bytes, verifyingKey.bytes);
    const signature = signingKey.sign('message', { context: 'context' });
    assert.equal(signature.length, sizes(degree).signature);
    assert.ok(verifyingKey.verify(signature, 'message', { context: 'context' }));
    const digest = createHash('sha256').update('message').digest();
    assert.ok(verifyingKey.verify(signingKey.sign(digest, { hashId: HashId.SHA256 }), digest, { hashId: HashId.SHA256 }));
    const mu = new Uint8Array(64);
    assert.ok(verifyingKey.verify(signingKey.sign(mu, { hashId: HashId.EXTERNAL_MU }), mu, { hashId: HashId.EXTERNAL_MU }));
  });
}

test('deterministic given seed and randomness', () => {
  const seed = new Uint8Array(32).fill(7);
  const randomness = new Uint8Array(40).fill(9);
  const first = keygen(512, seed).signingKey;
  const second = keygen(512, seed).signingKey;
  assert.deepEqual(first.bytes, second.bytes);
  assert.deepEqual(first.sign('m', { randomness }), second.sign('m', { randomness }));
});

test('rejected signatures', () => {
  const { signingKey, verifyingKey } = keygen(512);
  const other = keygen(512).verifyingKey;
  const signature = signingKey.sign('message');
  const altered = signature.slice();
  altered[altered.length >> 1] ^= 0x10;
  assert.equal(verifyingKey.verify(signature, 'other'), false);
  assert.equal(verifyingKey.verify(signature, 'message', { context: 'x' }), false);
  assert.equal(other.verify(signature, 'message'), false);
  assert.equal(verifyingKey.verify(altered, 'message'), false);
  assert.equal(verifyingKey.verify(signature.subarray(1), 'message'), false);
  assert.equal(verifyingKey.verify(new Uint8Array(0), 'message'), false);
});

test('bad arguments', () => {
  const { signingKey, verifyingKey } = keygen(512);
  const signature = signingKey.sign('message');
  const context = new Uint8Array(256);
  rejects(Status.CONTEXT_TOO_LONG, () => verifyingKey.verify(signature, 'message', { context }));
  rejects(Status.INVALID_ARGUMENT, () => verifyingKey.verify(signature, 'message', { hashId: 0x42 }));
  rejects(Status.INVALID_MESSAGE, () => verifyingKey.verify(signature, 'message', { hashId: HashId.EXTERNAL_MU }));
  rejects(Status.CONTEXT_TOO_LONG, () => signingKey.sign('message', { context }));
  rejects(Status.INVALID_MESSAGE, () => signingKey.sign('short', { hashId: HashId.EXTERNAL_MU }));
  rejects(Status.INVALID_VERIFYING_KEY, () => new VerifyingKey(verifyingKey.bytes.subarray(1)));
  rejects(Status.INVALID_VERIFYING_KEY, () => new VerifyingKey(new Uint8Array(sizes(512).verifyingKey)));
  rejects(Status.INVALID_SIGNING_KEY, () => new SigningKey(signingKey.bytes.subarray(1)));
  const bad = signingKey.bytes;
  bad[0] ^= 0xff;
  rejects(Status.INVALID_SIGNING_KEY, () => new SigningKey(bad));
  assert.throws(() => signingKey.sign('message', { randomness: new Uint8Array(39) }), RangeError);
  assert.throws(() => keygen(512, new Uint8Array(31)), RangeError);
  assert.throws(() => keygen(256), RangeError);
  assert.throws(() => verifyingKey.verify(signature, 42), TypeError);
});

test('hash ids that are not 32-bit integers are rejected', () => {
  const { signingKey, verifyingKey } = keygen(512);
  const signature = signingKey.sign('message');
  const signer = signingKey.signer();
  const verifier = verifyingKey.verifier();
  for (const hashId of [null, NaN, 'sha256', {}, 1.5, -1, 2 ** 32, 2 ** 32 + HashId.SHA256]) {
    rejects(Status.INVALID_ARGUMENT, () => verifyingKey.verify(signature, 'message', { hashId }));
    rejects(Status.INVALID_ARGUMENT, () => verifier.verify(signature, 'message', { hashId }));
    rejects(Status.INVALID_ARGUMENT, () => signingKey.sign('message', { hashId }));
    rejects(Status.INVALID_ARGUMENT, () => signer.sign('message', { hashId }));
  }
  rejects(Status.INVALID_ARGUMENT, () => verifyingKey.verify(signature, 'message', { hashId: 0xffffffff }));
  assert.ok(verifyingKey.verify(signature, 'message', { hashId: undefined }));
  signer.free();
  verifier.free();
});

test('concurrent init loads one instance', async () => {
  const fresh = await import('../falcon.js?concurrent-init');
  const loads = [fresh.init(), fresh.init(), fresh.init()];
  assert.equal(loads[1], loads[0]);
  assert.equal(loads[2], loads[0]);
  await Promise.all(loads);
  const signer = fresh.keygen(512, new Uint8Array(32)).signingKey.signer();
  await fresh.init();
  const signature = signer.sign('message');
  assert.ok(fresh.verify(fresh.keygen(512, new Uint8Array(32)).verifyingKey.bytes, signature, 'message'));
  signer.free();
});

test('init retries after a failed load', async () => {
  const fresh = await import('../falcon.js?failed-init');
  await assert.rejects(fresh.init(new Uint8Array([0, 1, 2, 3])));
  await fresh.init();
  assert.equal(fresh.sizes(512).signature, 666);
});

test('signing key clear', () => {
  const { signingKey, verifyingKey } = keygen(512);
  const length = signingKey.bytes.length;
  assert.ok(verifyingKey.verify(signingKey.sign('message'), 'message'));
  signingKey.clear();
  assert.deepEqual(signingKey.bytes, new Uint8Array(length));
  rejects(Status.NOT_DECODED, () => signingKey.sign('message'));
  rejects(Status.NOT_DECODED, () => signingKey.verifyingKey());
  rejects(Status.NOT_DECODED, () => signingKey.signer());
  const key = new SigningKey(keygen(512).signingKey.bytes);
  key[Symbol.dispose]();
  rejects(Status.NOT_DECODED, () => key.sign('message'));
});

test('large message grows memory', () => {
  const { signingKey, verifyingKey } = keygen(512);
  const message = new Uint8Array(3 << 20).fill(1);
  assert.ok(verifyingKey.verify(signingKey.sign(message), message));
});

test('signer and verifier: decoded once, freed', () => {
  const { signingKey, verifyingKey } = keygen(512);
  const signer = signingKey.signer();
  const verifier = verifyingKey.verifier();
  assert.equal(signer.degree, 512);
  assert.equal(verifier.degree, 512);
  const randomness = new Uint8Array(40).fill(3);
  const signature = signer.sign('message', { context: 'context', randomness });
  assert.deepEqual(signature, signingKey.sign('message', { context: 'context', randomness }));
  assert.ok(verifier.verify(signature, 'message', { context: 'context' }));
  assert.equal(verifier.verify(signature, 'other', { context: 'context' }), false);
  assert.deepEqual(signer.verifyingKey().bytes, verifyingKey.bytes);
  rejects(Status.CONTEXT_TOO_LONG, () => signer.sign('message', { context: new Uint8Array(256) }));
  rejects(Status.INVALID_ARGUMENT, () => verifier.verify(signature, 'message', { hashId: 0x42 }));
  signer.free();
  verifier.free();
  signer.free();
  rejects(Status.NOT_DECODED, () => signer.sign('message'));
  rejects(Status.NOT_DECODED, () => signer.verifyingKey());
  rejects(Status.NOT_DECODED, () => verifier.verify(signature, 'message'));
  rejects(Status.INVALID_SIGNING_KEY, () => new Signer(signingKey.bytes.subarray(1)));
  const bad = signingKey.bytes;
  bad[0] ^= 0xff;
  rejects(Status.INVALID_SIGNING_KEY, () => new Signer(bad));
  rejects(Status.INVALID_VERIFYING_KEY, () => new Verifier(new Uint8Array(sizes(512).verifyingKey)));
});

test('live and freed signers and verifiers do not overlap', () => {
  const keys = [512, 1024, 512].map((degree) => keygen(degree));
  const randomness = new Uint8Array(40).fill(1);
  const expected = keys.map(({ signingKey }) => signingKey.sign('message', { randomness }));
  for (let round = 0; round < 8; round++) {
    const signers = keys.map(({ signingKey }) => signingKey.signer());
    const verifiers = keys.map(({ verifyingKey }) => verifyingKey.verifier());
    signers[round % 3].free();
    signers[round % 3] = keys[round % 3].signingKey.signer();
    for (let i = 0; i < keys.length; i++) {
      const signature = signers[i].sign('message', { randomness });
      assert.deepEqual(signature, expected[i]);
      assert.ok(verifiers[i].verify(signature, 'message'));
      assert.ok(keys[i].verifyingKey.verify(signature, 'message'));
    }
    for (const handle of [...signers, ...verifiers]) handle.free();
  }
});

test('keygenEncoded returns the keys of keygen', () => {
  const seed = new Uint8Array(32).fill(5);
  for (const degree of [512, 1024]) {
    const { signingKey, verifyingKey } = keygenEncoded(degree, seed);
    const pair = keygen(degree, seed);
    assert.deepEqual(signingKey, pair.signingKey.bytes);
    assert.deepEqual(verifyingKey, pair.verifyingKey.bytes);
  }
  assert.throws(() => keygenEncoded(512, new Uint8Array(31)), RangeError);
});
