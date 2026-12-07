# Node and browser bindings (WebAssembly)

ESM package `fn-dsa-wasm`: the library built for `wasm32-freestanding` (single-threaded, simd128),
a small JavaScript wrapper and its TypeScript declarations. Node 20 or later, and browsers.

```js
import { HashId, init, keygen, keygenEncoded, VerifyingKey } from 'fn-dsa-wasm';

await init(); // fetches wasm/fn_dsa.wasm next to the module; or init(bytes | URL | WebAssembly.Module)
const { signingKey, verifyingKey } = keygen(512); // seed from crypto.getRandomValues, or keygen(512, seed)
const signature = signingKey.sign('message', { context: 'context' }); // Uint8Array
verifyingKey.verify(signature, 'message', { context: 'context' }); // true or false
signingKey.sign(digest, { hashId: HashId.SHA256, randomness }); // pre-hashed, explicit 40 bytes
new VerifyingKey(verifyingKey.bytes);

const signer = signingKey.signer(); // decoded once into WebAssembly memory, for many signatures
signer.sign('message'); // the same signatures as signingKey.sign
signer.free(); // wipes and releases it (or `using signer = ...`)
const verifier = verifyingKey.verifier(); // the same for verification: verifier.verify(...), free()
keygenEncoded(512, seed); // { signingKey, verifyingKey }: the encoded keys as Uint8Array, not decoded
```

The module imports nothing and has no randomness source or allocator: JavaScript copies every
buffer into linear memory above `__heap_base` for each call (growing it as needed) and wipes the
area after any call that touched a secret. A `SigningKey` keeps only the encoded key and decodes
it for each signature (a `VerifyingKey` for each verification): nothing of it stays in linear
memory between calls; its `clear()` (or `using`) wipes the encoded key. A `Signer` (or `Verifier`) decodes the key once into a block of linear
memory that it keeps until `free()`, which wipes the block and hands it to the next one; a handle
collected without `free()` is wiped then, when the garbage collector chooses. A `Signer` saves the
decoding and wiping of the key at each signature, about a tenth of a signature (Falcon-512, Apple
M4 Pro, Node 26): the rest of the gap with the native library is WebAssembly's. `verify` returns
`false` for a signature that does not verify and throws `FalconError` (with its `status`) for a
bad argument. There is no batch verification: the module is single-threaded. The module is built
with simd128 (about 6% faster signing than without, with the same signatures).

```sh
npm run build   # zig build wasm into wasm/fn_dsa.wasm (FALCON_ZIG, FALCON_ZIG_JOBS)
npm test        # node:test against vectors/
npm run bench
npm pack        # fn-dsa-wasm-<version>.tgz, as releases ship it
```

`browser/index.html` runs key generation, signing, verification and the vectors of `vectors/`
(keygen, verify, known answers) in a browser and shows the timings: serve the repository root and
open `/bindings/node/browser/`. `npm run browser` does it in headless Chrome (an installed Google
Chrome, or `CHROME`), through `playwright-core`, which this package does not depend on:
`npm install --no-save playwright-core` first. CI runs it. WebAssembly against the native library:
[docs/BINDINGS.md](../../docs/BINDINGS.md).
