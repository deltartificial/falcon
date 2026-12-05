// The conformance vectors of the Lean model (vectors/formal, see vectors/README.md): every verdict
// of the Falcon-512 and Falcon-1024 files. An error (FalconError) is a rejection.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import { FalconError, Verifier, init, verify } from '../falcon.js';

await init();

const VECTORS = new URL('../../../vectors/formal/', import.meta.url);
const field = (text) => (text === '-' ? new Uint8Array(0) : new Uint8Array(Buffer.from(text, 'hex')));

const rejection = (check) => {
  try {
    return check();
  } catch (error) {
    if (error instanceof FalconError) return false;
    throw error;
  }
};

const verdict = (key, signature, context, hashId, message) => {
  const result = rejection(() => verify(key, signature, message, { context, hashId }));
  const decoded = rejection(() => {
    const verifier = new Verifier(key);
    try {
      return verifier.verify(signature, message, { context, hashId });
    } finally {
      verifier.free();
    }
  });
  assert.equal(decoded, result);
  return result;
};

for (const logn of [9, 10]) {
  test(`formal vectors, logn ${logn}: every verdict matches the model`, () => {
    const lines = readFileSync(new URL(`logn${logn}.txt`, VECTORS), 'utf8').trim().split('\n');
    let accepted = 0;
    for (const line of lines) {
      const [name, expected, , , , code, key, signature, context, message] = line.split(' ');
      const result = verdict(field(key), field(signature), field(context), parseInt(code, 16), field(message));
      assert.equal(result, expected === 'accept', name);
      accepted += result ? 1 : 0;
    }
    assert.ok(accepted > 0 && accepted < lines.length);
  });
}
