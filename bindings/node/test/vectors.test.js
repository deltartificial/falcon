import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { HashId, SigningKey, Signer, VerifyingKey, init, keygen, keygenEncoded, sizes, verify } from '../falcon.js';

await init();

const VECTORS = new URL('../../../vectors/', import.meta.url);
const VECTORS_PER_DEGREE = 10;
const BULK_SIGNATURES = 64;
const LOGN = { 512: 9, 1024: 10 };
const encoder = new TextEncoder();

const read = (name) => new Uint8Array(readFileSync(new URL(name, VECTORS)));
const rows = (name, degree) =>
  readFileSync(new URL(name, VECTORS), 'utf8')
    .split('\n')
    .map((line) => line.split(' '))
    .filter((fields) => fields[0] === String(LOGN[degree]));
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const fromHex = (text) => new Uint8Array(Buffer.from(text, 'hex'));
const sha3 = (...parts) => {
  const hash = createHash('sha3-256');
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
};
const shake = (length, ...parts) => {
  const hash = createHash('shake256', { outputLength: length });
  for (const part of parts) hash.update(part);
  return new Uint8Array(hash.digest());
};
const u32 = (value) => new Uint8Array(new Uint32Array([value]).buffer);

const knownAnswerStream = (degree, index) => shake(72, Uint8Array.of(LOGN[degree]), u32(index));
const knownAnswerMessage = (index) =>
  index % 2 === 0 ? [HashId.RAW, encoder.encode('message')] : [HashId.SHA3_256, sha3('message')];

// Item of a file of known answers for logn 2 to 10, where the two supported degrees come last.
function tail(data, degree, index, field) {
  let end = data.length;
  if (degree === 512) end -= VECTORS_PER_DEGREE * sizes(1024)[field];
  const start = end - (VECTORS_PER_DEGREE - index) * sizes(degree)[field];
  return data.subarray(start, start + sizes(degree)[field]);
}

function extraSignature(key, index) {
  const logn = LOGN[key.degree];
  const contextLength = index * 28;
  const stream = shake(40 + contextLength + 1 + index * 100 + logn, encoder.encode('extra'), Uint8Array.of(logn, index));
  const randomness = stream.subarray(0, 40);
  const context = stream.subarray(40, 40 + contextLength);
  const message = stream.subarray(40 + contextLength);
  if (index % 3 === 1) return key.sign(sha3(message), { context, hashId: HashId.SHA3_256, randomness });
  return key.sign(message, { context, randomness });
}

for (const degree of [512, 1024]) {
  test(`keygen vectors ${degree}`, () => {
    for (const [, index, signingKey, verifyingKey] of rows('keygen.txt', degree)) {
      const pair = keygen(degree, knownAnswerStream(degree, Number(index)).subarray(0, 32));
      assert.equal(hex(pair.signingKey.bytes), signingKey);
      assert.equal(hex(pair.verifyingKey.bytes), verifyingKey);
      const encoded = keygenEncoded(degree, knownAnswerStream(degree, Number(index)).subarray(0, 32));
      assert.equal(hex(encoded.signingKey), signingKey);
      assert.equal(hex(encoded.verifyingKey), verifyingKey);
    }
  });

  test(`verify vectors ${degree}`, () => {
    for (const [, index, verifyingKey, signature] of rows('verify.txt', degree)) {
      const [hashId, message] = knownAnswerMessage(Number(index));
      const key = new VerifyingKey(fromHex(verifyingKey));
      assert.ok(key.verify(fromHex(signature), message, { context: 'domain', hashId }));
      assert.ok(verify(fromHex(verifyingKey), fromHex(signature), message, { context: 'domain', hashId }));
      assert.equal(key.verify(fromHex(signature), 'other', { context: 'domain', hashId }), false);
      const verifier = key.verifier();
      assert.ok(verifier.verify(fromHex(signature), message, { context: 'domain', hashId }));
      assert.equal(verifier.verify(fromHex(signature), 'other', { context: 'domain', hashId }), false);
      verifier.free();
    }
  });

  test(`known answers ${degree}`, () => {
    const signingKeys = read('signing_keys.bin');
    const signatures = read('kat_signatures.bin');
    const extras = read('extra_signatures.bin');
    for (const [, index, digest] of rows('kat.txt', degree)) {
      const stream = knownAnswerStream(degree, Number(index));
      const { signingKey, verifyingKey } = keygen(degree, stream.subarray(0, 32));
      assert.deepEqual(signingKey.bytes, tail(signingKeys, degree, Number(index), 'signingKey'));
      const [hashId, message] = knownAnswerMessage(Number(index));
      const signature = signingKey.sign(message, { context: 'domain', hashId, randomness: stream.subarray(32) });
      assert.deepEqual(signature, tail(signatures, degree, Number(index), 'signature'));
      assert.equal(hex(sha3(signingKey.bytes, verifyingKey.bytes, signature)), digest);
      assert.deepEqual(extraSignature(signingKey, Number(index)), tail(extras, degree, Number(index), 'signature'));
      const signer = signingKey.signer();
      assert.deepEqual(signer.sign(message, { context: 'domain', hashId, randomness: stream.subarray(32) }), signature);
      assert.deepEqual(extraSignature(signer, Number(index)), tail(extras, degree, Number(index), 'signature'));
      signer.free();
    }
  });

  test(`bulk ${degree}`, () => {
    const { signingKey } = keygen(degree, knownAnswerStream(degree, 0).subarray(0, 32));
    const signer = new Signer(signingKey.bytes);
    for (const key of [signingKey, signer]) {
      const all = createHash('sha3-256');
      for (let counter = 0; counter < BULK_SIGNATURES; counter++) {
        const randomness = shake(40, encoder.encode('bulk'), Uint8Array.of(LOGN[degree]), u32(counter));
        const message = new Uint8Array([...encoder.encode('bulk message '), ...u32(counter)]);
        all.update(key.sign(message, { randomness }));
      }
      assert.equal(all.digest('hex'), rows('bulk.txt', degree)[0][1]);
    }
    signer.free();
  });
}

test('signing key round trip', () => {
  const { signingKey } = keygen(512, knownAnswerStream(512, 0).subarray(0, 32));
  assert.deepEqual(new SigningKey(signingKey.bytes).bytes, signingKey.bytes);
});
