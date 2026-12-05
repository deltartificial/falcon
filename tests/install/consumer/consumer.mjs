import { init, keygen } from 'falcon-wasm';

await init();
const { signingKey, verifyingKey } = keygen(512, new Uint8Array(32).fill(42));
const signature = signingKey.sign('message', { context: 'context' });
if (!verifyingKey.verify(signature, 'message', { context: 'context' })) throw new Error('signature rejected');
if (verifyingKey.verify(signature, 'other', { context: 'context' })) throw new Error('another message verified');
console.log(`node: keygen, sign and verify ok (${signature.length} byte signature)`);
