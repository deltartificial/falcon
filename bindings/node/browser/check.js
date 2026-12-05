// Key generation, signing and verification in the browser, with the vectors of vectors/:
// keygen.txt, verify.txt and the known answers of kat.txt for both degrees. The result is
// document.body.dataset.result ("pass" or "fail") and the table of the page.
import { HashId, VerifyingKey, init, keygen, verify } from '../falcon.js';

const VECTORS = new URL('../../../vectors/', import.meta.url);
const LOGN = { 512: 9, 1024: 10 };
const encoder = new TextEncoder();
const results = [];

// Keccak-f[1600] on BigInt lanes: SHAKE256 and SHA3-256, enough for a few seeds and digests.
const MASK = (1n << 64n) - 1n;
const ROTATIONS = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const ROUND_CONSTANTS = (() => {
  const constants = [];
  let state = 1;
  for (let round = 0; round < 24; round++) {
    let constant = 0n;
    for (let bit = 0; bit < 7; bit++) {
      if (state & 1) constant |= 1n << BigInt((1 << bit) - 1);
      state = state & 0x80 ? ((state << 1) ^ 0x71) & 0xff : state << 1;
    }
    constants.push(constant);
  }
  return constants;
})();
const rotate = (lane, count) => (count === 0 ? lane : ((lane << BigInt(count)) | (lane >> BigInt(64 - count))) & MASK);

function permute(lanes) {
  for (const constant of ROUND_CONSTANTS) {
    const parity = [0, 1, 2, 3, 4].map((x) => lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20]);
    for (let x = 0; x < 5; x++) {
      const delta = parity[(x + 4) % 5] ^ rotate(parity[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) lanes[x + y] ^= delta;
    }
    const moved = new Array(25);
    for (let x = 0; x < 5; x++) {
      for (let y = 0; y < 5; y++) moved[y + 5 * ((2 * x + 3 * y) % 5)] = rotate(lanes[x + 5 * y], ROTATIONS[x + 5 * y]);
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) lanes[x + y] = moved[x + y] ^ (~moved[((x + 1) % 5) + y] & MASK & moved[((x + 2) % 5) + y]);
    }
    lanes[0] ^= constant;
  }
}

function keccak(rate, suffix, length, ...parts) {
  const input = concat(...parts);
  const padded = new Uint8Array(Math.floor(input.length / rate + 1) * rate);
  padded.set(input);
  padded[input.length] ^= suffix;
  padded[padded.length - 1] ^= 0x80;
  const lanes = new Array(25).fill(0n);
  for (let offset = 0; offset < padded.length; offset += rate) {
    for (let lane = 0; lane < rate / 8; lane++) {
      let value = 0n;
      for (let byte = 7; byte >= 0; byte--) value = (value << 8n) | BigInt(padded[offset + 8 * lane + byte]);
      lanes[lane] ^= value;
    }
    permute(lanes);
  }
  const output = new Uint8Array(length);
  for (let produced = 0; produced < length; ) {
    for (let lane = 0; lane < rate / 8 && produced < length; lane++) {
      for (let byte = 0; byte < 8 && produced < length; byte++) output[produced++] = Number((lanes[lane] >> BigInt(8 * byte)) & 0xffn);
    }
    if (produced < length) permute(lanes);
  }
  return output;
}

const shake256 = (length, ...parts) => keccak(136, 0x1f, length, ...parts);
const sha3 = (...parts) => keccak(136, 0x06, 32, ...parts);
const concat = (...parts) => {
  const all = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    all.set(part, offset);
    offset += part.length;
  }
  return all;
};
const hex = (bytes) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
const fromHex = (text) => Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));
const u32 = (value) => new Uint8Array(new Uint32Array([value]).buffer);
const knownAnswerStream = (degree, index) => shake256(72, Uint8Array.of(LOGN[degree]), u32(index));
const knownAnswerMessage = (index) =>
  index % 2 === 0 ? [HashId.RAW, encoder.encode('message')] : [HashId.SHA3_256, sha3(encoder.encode('message'))];

async function rows(name, degree) {
  const text = await (await fetch(new URL(name, VECTORS))).text();
  return text
    .split('\n')
    .map((line) => line.split(' '))
    .filter((fields) => fields[0] === String(LOGN[degree]));
}

function check(name, test, count = 1) {
  const start = performance.now();
  let pass;
  let detail = '';
  try {
    pass = test() !== false;
  } catch (error) {
    pass = false;
    detail = ` (${error.message})`;
  }
  const micros = ((performance.now() - start) * 1000) / count;
  results.push({ name, pass, micros });
  const row = document.createElement('tr');
  row.innerHTML = `<td></td><td class="${pass ? 'pass' : 'fail'}">${pass ? 'pass' : 'fail'}${detail}</td><td>${micros.toFixed(1)} µs${count > 1 ? ' per call' : ''}</td>`;
  row.firstChild.textContent = name;
  document.getElementById('results').append(row);
}

async function run() {
  const start = performance.now();
  await init();
  check('init', () => true);
  for (const degree of [512, 1024]) {
    const seed = crypto.getRandomValues(new Uint8Array(32));
    let pair;
    let signature;
    check(`keygen ${degree}`, () => (pair = keygen(degree, seed)) !== undefined);
    check(`sign ${degree}`, () => (signature = pair.signingKey.sign('message', { context: 'browser' })).length > 0);
    check(`verify ${degree}`, () => pair.verifyingKey.verify(signature, 'message', { context: 'browser' }));
    check(`reject ${degree}`, () => !pair.verifyingKey.verify(signature, 'other', { context: 'browser' }));
    const signRuns = 50;
    check(`sign ${degree} x${signRuns}`, () => {
      for (let run = 0; run < signRuns; run++) pair.signingKey.sign('message', { context: 'browser' });
    }, signRuns);
    const verifyRuns = 200;
    check(`verify ${degree} x${verifyRuns}`, () => {
      for (let run = 0; run < verifyRuns; run++) if (!pair.verifyingKey.verify(signature, 'message', { context: 'browser' })) return false;
    }, verifyRuns);
    const keygenRows = await rows('keygen.txt', degree);
    check(`keygen vectors ${degree} (${keygenRows.length})`, () =>
      keygenRows.every(([, index, signingKey, verifyingKey]) => {
        const known = keygen(degree, knownAnswerStream(degree, Number(index)).subarray(0, 32));
        return hex(known.signingKey.bytes) === signingKey && hex(known.verifyingKey.bytes) === verifyingKey;
      }),
    );
    const verifyRows = await rows('verify.txt', degree);
    check(`verify vectors ${degree} (${verifyRows.length})`, () =>
      verifyRows.every(([, index, verifyingKey, signature]) => {
        const [hashId, message] = knownAnswerMessage(Number(index));
        const key = new VerifyingKey(fromHex(verifyingKey));
        return (
          key.verify(fromHex(signature), message, { context: 'domain', hashId }) &&
          verify(fromHex(verifyingKey), fromHex(signature), message, { context: 'domain', hashId }) &&
          !key.verify(fromHex(signature), encoder.encode('other'), { context: 'domain', hashId })
        );
      }),
    );
    const katRows = await rows('kat.txt', degree);
    check(`known answers ${degree} (${katRows.length})`, () =>
      katRows.every(([, index, digest]) => {
        const stream = knownAnswerStream(degree, Number(index));
        const { signingKey, verifyingKey } = keygen(degree, stream.subarray(0, 32));
        const [hashId, message] = knownAnswerMessage(Number(index));
        const known = signingKey.sign(message, { context: 'domain', hashId, randomness: stream.subarray(32) });
        return hex(sha3(signingKey.bytes, verifyingKey.bytes, known)) === digest;
      }),
    );
  }
  const pass = results.every((result) => result.pass);
  const status = document.getElementById('status');
  status.textContent = `${pass ? 'pass' : 'fail'}: ${results.length} checks in ${(performance.now() - start).toFixed(0)} ms, ${navigator.userAgent}`;
  status.className = pass ? 'pass' : 'fail';
  window.falconResults = results;
  document.body.dataset.result = pass ? 'pass' : 'fail';
}

run().catch((error) => {
  document.getElementById('status').textContent = `fail: ${error.stack ?? error}`;
  document.body.dataset.result = 'fail';
});
