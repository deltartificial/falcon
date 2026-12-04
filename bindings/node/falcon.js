export const SEED_SIZE = 32;
export const RANDOMNESS_SIZE = 40;
export const CONTEXT_SIZE_MAX = 255;
export const EXTERNAL_MU_SIZE = 64;

export const HashId = Object.freeze({
  RAW: 0x00,
  SHA256: 0x01,
  SHA384: 0x02,
  SHA512: 0x03,
  SHA512_256: 0x06,
  SHA3_256: 0x08,
  SHA3_384: 0x09,
  SHA3_512: 0x0a,
  SHAKE128: 0x0b,
  SHAKE256: 0x0c,
  EXTERNAL_MU: 0xfe,
});

export const Status = Object.freeze({
  OK: 0,
  INVALID_ARGUMENT: -1,
  BUFFER_LENGTH: -2,
  ALIGNMENT: -3,
  NOT_DECODED: -4,
  INVALID_SIGNING_KEY: -5,
  INVALID_VERIFYING_KEY: -6,
  INVALID_SIGNATURE: -7,
  CONTEXT_TOO_LONG: -8,
  INVALID_MESSAGE: -9,
  SIGNING_FAILED: -10,
  FAULT_DETECTED: -11,
});

const DECODED_SIGNING_KEY_SIZE = 122880;
const DECODED_VERIFYING_KEY_SIZE = 4096;
const KEYGEN_SCRATCH_SIZE = 49152;
const PAGE_SIZE = 65536;
const LOGN = { 512: 9, 1024: 10 };

export class FalconError extends Error {
  constructor(status) {
    const name = Object.keys(Status).find((key) => Status[key] === status) ?? `STATUS_${status}`;
    super(name.toLowerCase().replaceAll('_', ' '));
    this.name = 'FalconError';
    this.status = status;
    this.code = name;
  }
}

function check(status) {
  if (status !== Status.OK) throw new FalconError(status);
}

let library;

export async function init(source = new URL('./wasm/falcon.wasm', import.meta.url)) {
  if (library) return;
  if (typeof source === 'string' || source instanceof URL) {
    const url = new URL(source, import.meta.url);
    if (url.protocol === 'file:') {
      const { readFile } = await import('node:fs/promises');
      source = await readFile(url);
    } else {
      source = await (await fetch(url)).arrayBuffer();
    }
  }
  const result = await WebAssembly.instantiate(source, {});
  const exports = (result.instance ?? result).exports;
  library = { exports, heapBase: exports.__heap_base.value };
}

function exports() {
  if (!library) throw new Error('falcon: call init() first');
  return library.exports;
}

// Every call works in linear memory above __heap_base, which it claims from the start.
class Arena {
  constructor() {
    this.top = library.heapBase;
  }

  alloc(length) {
    const start = (this.top + 7) & ~7;
    this.top = start + length;
    const memory = library.exports.memory;
    if (this.top > memory.buffer.byteLength) {
      memory.grow(Math.ceil((this.top - memory.buffer.byteLength) / PAGE_SIZE));
    }
    return start;
  }

  put(bytes) {
    const pointer = this.alloc(bytes.length);
    this.view(pointer, bytes.length).set(bytes);
    return pointer;
  }

  view(pointer, length) {
    return new Uint8Array(library.exports.memory.buffer, pointer, length);
  }

  read(pointer, length) {
    return this.view(pointer, length).slice();
  }

  wipe() {
    this.view(library.heapBase, this.top - library.heapBase).fill(0);
  }
}

function bytes(value, name) {
  if (typeof value === 'string') return new TextEncoder().encode(value);
  if (value instanceof Uint8Array) return value;
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  throw new TypeError(`${name} must be a Uint8Array or a string`);
}

function fixed(value, length, name) {
  const array = bytes(value, name);
  if (array.length !== length) throw new RangeError(`${name} must be ${length} bytes`);
  return array;
}

function random(length) {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

function logn(degree) {
  const value = LOGN[degree];
  if (value === undefined) throw new RangeError('degree must be 512 or 1024');
  return value;
}

export function sizes(degree) {
  const n = logn(degree);
  const api = exports();
  return {
    signingKey: api.falcon_signing_key_size(n),
    verifyingKey: api.falcon_verifying_key_size(n),
    signature: api.falcon_signature_size(n),
  };
}

function degreeOf(length, field) {
  return [512, 1024].find((degree) => sizes(degree)[field] === length);
}

export class VerifyingKey {
  #bytes;

  constructor(encoded) {
    this.#bytes = bytes(encoded, 'verifying key').slice();
    this.degree = degreeOf(this.#bytes.length, 'verifyingKey');
    if (this.degree === undefined) throw new FalconError(Status.INVALID_VERIFYING_KEY);
    const arena = new Arena();
    const storage = arena.alloc(DECODED_VERIFYING_KEY_SIZE);
    const key = arena.put(this.#bytes);
    check(exports().falcon_verifying_key_decode(storage, DECODED_VERIFYING_KEY_SIZE, key, this.#bytes.length));
  }

  get bytes() {
    return this.#bytes.slice();
  }

  verify(signature, message, { context = new Uint8Array(0), hashId = HashId.RAW } = {}) {
    signature = bytes(signature, 'signature');
    message = bytes(message, 'message');
    context = bytes(context, 'context');
    const arena = new Arena();
    const status = exports().falcon_verify(
      arena.put(this.#bytes), this.#bytes.length,
      arena.put(signature), signature.length,
      arena.put(context), context.length,
      hashId,
      arena.put(message), message.length,
    );
    if (status === Status.INVALID_SIGNATURE) return false;
    check(status);
    return true;
  }
}

export class SigningKey {
  #bytes;

  constructor(encoded) {
    this.#bytes = bytes(encoded, 'signing key').slice();
    this.degree = degreeOf(this.#bytes.length, 'signingKey');
    if (this.degree === undefined) throw new FalconError(Status.INVALID_SIGNING_KEY);
    this.#decoded(() => {});
  }

  get bytes() {
    return this.#bytes.slice();
  }

  #decoded(use) {
    const arena = new Arena();
    try {
      const storage = arena.alloc(DECODED_SIGNING_KEY_SIZE);
      check(exports().falcon_signing_key_decode(storage, DECODED_SIGNING_KEY_SIZE, arena.put(this.#bytes), this.#bytes.length));
      return use(arena, storage);
    } finally {
      arena.wipe();
    }
  }

  verifyingKey() {
    const length = sizes(this.degree).verifyingKey;
    return new VerifyingKey(this.#decoded((arena, storage) => {
      const key = arena.alloc(length);
      check(exports().falcon_signing_key_to_verifying_key(storage, key, length));
      return arena.read(key, length);
    }));
  }

  sign(message, { context = new Uint8Array(0), hashId = HashId.RAW, randomness = random(RANDOMNESS_SIZE) } = {}) {
    message = bytes(message, 'message');
    context = bytes(context, 'context');
    randomness = fixed(randomness, RANDOMNESS_SIZE, 'randomness');
    const length = sizes(this.degree).signature;
    return this.#decoded((arena, storage) => {
      const signature = arena.alloc(length);
      check(exports().falcon_sign(
        storage,
        arena.put(randomness),
        arena.put(context), context.length,
        hashId,
        arena.put(message), message.length,
        signature, length,
      ));
      return arena.read(signature, length);
    });
  }
}

export function keygen(degree = 512, seed = random(SEED_SIZE)) {
  const n = logn(degree);
  seed = fixed(seed, SEED_SIZE, 'seed');
  const { signingKey, verifyingKey } = sizes(degree);
  const arena = new Arena();
  let encoded;
  try {
    const scratch = arena.alloc(KEYGEN_SCRATCH_SIZE);
    const sk = arena.alloc(signingKey);
    const vk = arena.alloc(verifyingKey);
    check(exports().falcon_keygen(n, arena.put(seed), sk, signingKey, vk, verifyingKey, scratch, KEYGEN_SCRATCH_SIZE));
    encoded = { signingKey: arena.read(sk, signingKey), verifyingKey: arena.read(vk, verifyingKey) };
  } finally {
    arena.wipe();
  }
  try {
    return { signingKey: new SigningKey(encoded.signingKey), verifyingKey: new VerifyingKey(encoded.verifyingKey) };
  } finally {
    encoded.signingKey.fill(0);
  }
}

export function verify(verifyingKey, signature, message, options) {
  return new VerifyingKey(verifyingKey).verify(signature, message, options);
}
