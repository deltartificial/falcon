// The WebAssembly harness of docs/BENCH.md: bindings/node/falcon.js with zig-out/wasm/falcon.wasm
// (zig build wasm). Key generation returns the encoded keys (keygenEncoded); signing and
// verification use keys decoded once (Signer, Verifier). Single-threaded, so without batch
// verification.
import { readFile } from 'node:fs/promises';
import { init, keygen, keygenEncoded, Signer } from '../../bindings/node/falcon.js';
import { main } from './harness.mjs';

await init(await readFile(new URL('../../zig-out/wasm/falcon.wasm', import.meta.url)));

main('node-wasm', {
  keygen: (logn, seed) => keygenEncoded(1 << logn, seed),
  keys(logn, seed) {
    const { signingKey, verifyingKey } = keygen(1 << logn, seed);
    const signer = signingKey.signer();
    const verifier = verifyingKey.verifier();
    if (!(signer instanceof Signer)) throw new Error('keygen');
    return {
      sign: (randomness, message) => signer.sign(message, { randomness }),
      verify: (signature, message) => verifier.verify(signature, message),
    };
  },
});
