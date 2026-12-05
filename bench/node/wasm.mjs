// The WebAssembly harness of docs/BENCH.md: bindings/node/falcon.js with zig-out/wasm/falcon.wasm
// (zig build wasm). Single-threaded, so without batch verification.
import { readFile } from 'node:fs/promises';
import { init, keygen, SigningKey } from '../../bindings/node/falcon.js';
import { main } from './harness.mjs';

await init(await readFile(new URL('../../zig-out/wasm/falcon.wasm', import.meta.url)));

main('node-wasm', {
  keygen: (logn, seed) => keygen(1 << logn, seed),
  keys(logn, seed) {
    const { signingKey, verifyingKey } = keygen(1 << logn, seed);
    if (!(signingKey instanceof SigningKey)) throw new Error('keygen');
    return {
      sign: (randomness, message) => signingKey.sign(message, { randomness }),
      verify: (signature, message) => verifyingKey.verify(signature, message),
    };
  },
});
