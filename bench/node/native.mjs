// The native Node harness of docs/BENCH.md: addon.c, an N-API addon over the C ABI, built by
// bench/run into bench/build/falcon_bench.node.
import { createRequire } from 'node:module';
import { main } from './harness.mjs';

const addon = createRequire(import.meta.url)('../build/falcon_bench.node');

main('node', {
  keygen: (logn, seed) => addon.keygen(logn, seed),
  keys(logn, seed) {
    const [signingKey, verifyingKey] = addon.keygen(logn, seed).map((encoded, index) =>
      index === 0 ? addon.signingKey(encoded) : addon.verifyingKey(encoded));
    return {
      verifyingKey,
      sign: (randomness, message) => addon.sign(signingKey, randomness, message),
      verify: (signature, message) => addon.verify(verifyingKey, signature, message),
    };
  },
  verifyBatch: (keys, signatures, messages, threads) => addon.verifyBatch(keys.verifyingKey, signatures, messages, threads),
});
