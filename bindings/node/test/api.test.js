import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';

import { FalconError, HashId, SigningKey, Status, VerifyingKey, init, keygen, sizes } from '../falcon.js';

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

test('large message grows memory', () => {
  const { signingKey, verifyingKey } = keygen(512);
  const message = new Uint8Array(3 << 20).fill(1);
  assert.ok(verifyingKey.verify(signingKey.sign(message), message));
});
