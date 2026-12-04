import { init, keygen } from './falcon.js';

await init();

function time(name, runs, fn) {
  fn();
  const start = performance.now();
  for (let i = 0; i < runs; i++) fn();
  console.log(`${name.padEnd(16)} ${((performance.now() - start) * 1000 / runs).toFixed(1).padStart(9)} us`);
}

for (const degree of [512, 1024]) {
  const { signingKey, verifyingKey } = keygen(degree, new Uint8Array(32));
  const signature = signingKey.sign('message');
  time(`keygen ${degree}`, 20, () => keygen(degree, new Uint8Array(32)));
  time(`sign ${degree}`, 500, () => signingKey.sign('message'));
  time(`verify ${degree}`, 2000, () => verifyingKey.verify(signature, 'message'));
}
