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
const MEMORY_SIZE_MAX = 2 ** 32;
const UINT32_MAX = 0xffffffff;
const LOGN = { 512: 9, 1024: 10 };
const SIGNATURE_SIZE = { 512: 666, 1024: 1280 };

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
let loading;

// Concurrent calls share one load; a failed load can be retried.
export function init(source = new URL('./wasm/fn_dsa.wasm', import.meta.url)) {
  if (library) return Promise.resolve();
  loading ??= load(source).finally(() => {
    loading = undefined;
  });
  return loading;
}

async function load(source) {
  if (typeof source === 'string' || source instanceof URL) {
    const url = new URL(source, import.meta.url);
    if (url.protocol === 'file:') {
      const { readFile } = await import('node:fs/promises');
      source = await readFile(url);
    } else {
      const response = await fetch(url);
      if (!response.ok) throw new Error(`falcon: fetching ${url} failed with HTTP ${response.status}`);
      source = await response.arrayBuffer();
    }
  }
  const result = await WebAssembly.instantiate(source, {});
  const exports = (result.instance ?? result).exports;
  const heapBase = exports.__heap_base.value;
  library = { exports, heapBase, top: heapBase, free: new Map() };
}

function exports() {
  if (!library) throw new Error('falcon: call init() first');
  return library.exports;
}

// Linear memory addresses reach 4 GiB: bitwise operators, on signed 32 bits, would wrap past 2 GiB.
function align(address) {
  return Math.ceil(address / 8) * 8;
}

function reserve(end) {
  if (end > MEMORY_SIZE_MAX) throw new RangeError('falcon: WebAssembly memory exhausted');
  const memory = library.exports.memory;
  if (end > memory.buffer.byteLength) {
    memory.grow(Math.ceil((end - memory.buffer.byteLength) / PAGE_SIZE));
  }
}

// Decoded keys live in blocks of linear memory claimed from __heap_base up and kept, per size, for
// reuse when released (wiped first). Every call works in an arena above the highest block.
function claim(size) {
  const blocks = library.free.get(size);
  if (blocks?.length) return blocks.pop();
  const start = align(library.top);
  reserve(start + size);
  library.top = start + size;
  return start;
}

function release(pointer, size) {
  new Uint8Array(library.exports.memory.buffer, pointer, size).fill(0);
  if (!library.free.has(size)) library.free.set(size, []);
  library.free.get(size).push(pointer);
}

class Arena {
  constructor() {
    this.start = library.top;
    this.top = library.top;
  }

  alloc(length) {
    const start = align(this.top);
    this.top = start + length;
    reserve(this.top);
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
    this.view(this.start, this.top - this.start).fill(0);
  }
}

const encoder = new TextEncoder();

function bytes(value, name) {
  if (typeof value === 'string') return encoder.encode(value);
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

// WebAssembly would take any value (null, NaN, a string, 2 ** 32) as an i32, most of them as 0 (RAW).
function hashIdOf(value) {
  if (!Number.isInteger(value) || value < 0 || value > UINT32_MAX) throw new FalconError(Status.INVALID_ARGUMENT);
  return value;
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

function verifyStatus(status) {
  if (status === Status.INVALID_SIGNATURE) return false;
  check(status);
  return true;
}

// A block of linear memory holding a decoded key, released (wiped) by free() or, failing that,
// when its owner is collected.
const blocks = new FinalizationRegistry(({ pointer, size }) => release(pointer, size));

class Block {
  constructor(owner, size) {
    this.size = size;
    this.pointer = claim(size);
    this.token = {};
    blocks.register(owner, { pointer: this.pointer, size }, this.token);
  }

  get live() {
    return this.pointer !== 0;
  }

  free() {
    if (!this.live) return;
    blocks.unregister(this.token);
    release(this.pointer, this.size);
    this.pointer = 0;
  }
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
    return verifyStatus(exports().falcon_verify(
      arena.put(this.#bytes), this.#bytes.length,
      arena.put(signature), signature.length,
      arena.put(context), context.length,
      hashIdOf(hashId),
      arena.put(message), message.length,
    ));
  }

  /** A Verifier: this key decoded once into WebAssembly memory, until its free(). */
  verifier() {
    return new Verifier(this.#bytes);
  }
}

export class Verifier {
  #block;

  constructor(encoded) {
    encoded = bytes(encoded, 'verifying key');
    this.degree = degreeOf(encoded.length, 'verifyingKey');
    if (this.degree === undefined) throw new FalconError(Status.INVALID_VERIFYING_KEY);
    this.#block = new Block(this, DECODED_VERIFYING_KEY_SIZE);
    const arena = new Arena();
    const status = exports().falcon_verifying_key_decode(
      this.#block.pointer, DECODED_VERIFYING_KEY_SIZE, arena.put(encoded), encoded.length);
    if (status !== Status.OK) this.#block.free();
    check(status);
  }

  verify(signature, message, { context = new Uint8Array(0), hashId = HashId.RAW } = {}) {
    if (!this.#block.live) throw new FalconError(Status.NOT_DECODED);
    signature = bytes(signature, 'signature');
    message = bytes(message, 'message');
    context = bytes(context, 'context');
    const arena = new Arena();
    return verifyStatus(exports().falcon_verify_decoded(
      this.#block.pointer,
      arena.put(signature), signature.length,
      arena.put(context), context.length,
      hashIdOf(hashId),
      arena.put(message), message.length,
    ));
  }

  /** Releases the decoded key; verifying afterwards throws FalconError (NOT_DECODED). */
  free() {
    this.#block.free();
  }

  [Symbol.dispose]() {
    this.free();
  }
}

export class SigningKey {
  #bytes;
  #cleared = false;

  constructor(encoded) {
    this.#bytes = bytes(encoded, 'signing key').slice();
    this.degree = degreeOf(this.#bytes.length, 'signingKey');
    if (this.degree === undefined) {
      this.clear();
      throw new FalconError(Status.INVALID_SIGNING_KEY);
    }
    try {
      this.#decoded(() => {});
    } catch (error) {
      this.clear();
      throw error;
    }
  }

  get bytes() {
    return this.#bytes.slice();
  }

  /** Wipes the encoded key; signing afterwards throws FalconError (NOT_DECODED). */
  clear() {
    this.#bytes.fill(0);
    this.#cleared = true;
  }

  [Symbol.dispose]() {
    this.clear();
  }

  #live() {
    if (this.#cleared) throw new FalconError(Status.NOT_DECODED);
  }

  #decoded(use) {
    this.#live();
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

  sign(message, options) {
    return this.#decoded((arena, storage) => signWith(storage, this.degree, message, options, arena));
  }

  /** A Signer: this key decoded once into WebAssembly memory, until its free(). */
  signer() {
    this.#live();
    return new Signer(this.#bytes);
  }
}

// Signs with the decoded key at storage, in the arena given or in one of its own, which it wipes.
function signWith(storage, degree, message, options, arena) {
  const { context = new Uint8Array(0), hashId = HashId.RAW, randomness } = options ?? {};
  message = bytes(message, 'message');
  const contextBytes = bytes(context, 'context');
  const id = hashIdOf(hashId);
  const drawn = randomness === undefined;
  const randomnessBytes = drawn ? random(RANDOMNESS_SIZE) : fixed(randomness, RANDOMNESS_SIZE, 'randomness');
  const length = SIGNATURE_SIZE[degree];
  const own = arena === undefined;
  if (own) arena = new Arena();
  try {
    const signature = arena.alloc(length);
    check(exports().falcon_sign(
      storage,
      arena.put(randomnessBytes),
      arena.put(contextBytes), contextBytes.length,
      id,
      arena.put(message), message.length,
      signature, length,
    ));
    return arena.read(signature, length);
  } finally {
    if (own) arena.wipe();
    if (drawn) randomnessBytes.fill(0);
  }
}

export class Signer {
  #block;

  constructor(encoded) {
    encoded = bytes(encoded, 'signing key');
    this.degree = degreeOf(encoded.length, 'signingKey');
    if (this.degree === undefined) throw new FalconError(Status.INVALID_SIGNING_KEY);
    this.#block = new Block(this, DECODED_SIGNING_KEY_SIZE);
    const arena = new Arena();
    let status;
    try {
      status = exports().falcon_signing_key_decode(
        this.#block.pointer, DECODED_SIGNING_KEY_SIZE, arena.put(encoded), encoded.length);
    } finally {
      arena.wipe();
    }
    if (status !== Status.OK) this.#block.free();
    check(status);
  }

  #storage() {
    if (!this.#block.live) throw new FalconError(Status.NOT_DECODED);
    return this.#block.pointer;
  }

  verifyingKey() {
    const storage = this.#storage();
    const length = sizes(this.degree).verifyingKey;
    const arena = new Arena();
    const key = arena.alloc(length);
    check(exports().falcon_signing_key_to_verifying_key(storage, key, length));
    return new VerifyingKey(arena.read(key, length));
  }

  sign(message, options) {
    return signWith(this.#storage(), this.degree, message, options);
  }

  /** Wipes and releases the decoded key; signing afterwards throws FalconError (NOT_DECODED). */
  free() {
    this.#block.free();
  }

  [Symbol.dispose]() {
    this.free();
  }
}

function generate(degree, seed) {
  const n = logn(degree);
  seed = fixed(seed, SEED_SIZE, 'seed');
  const { signingKey, verifyingKey } = sizes(degree);
  const arena = new Arena();
  try {
    const scratch = arena.alloc(KEYGEN_SCRATCH_SIZE);
    const sk = arena.alloc(signingKey);
    const vk = arena.alloc(verifyingKey);
    check(exports().falcon_keygen(n, arena.put(seed), sk, signingKey, vk, verifyingKey, scratch, KEYGEN_SCRATCH_SIZE));
    return { signingKey: arena.read(sk, signingKey), verifyingKey: arena.read(vk, verifyingKey) };
  } finally {
    arena.wipe();
  }
}

// generate with the seed given, or with one drawn here and wiped afterwards.
function generateSeeded(degree, seed) {
  if (seed !== undefined) return generate(degree, seed);
  const drawn = random(SEED_SIZE);
  try {
    return generate(degree, drawn);
  } finally {
    drawn.fill(0);
  }
}

export function keygen(degree = 512, seed) {
  const encoded = generateSeeded(degree, seed);
  try {
    return { signingKey: new SigningKey(encoded.signingKey), verifyingKey: new VerifyingKey(encoded.verifyingKey) };
  } finally {
    encoded.signingKey.fill(0);
  }
}

/** The encoded keys of keygen(degree, seed), not decoded; the caller wipes the signing key. */
export function keygenEncoded(degree = 512, seed) {
  return generateSeeded(degree, seed);
}

export function verify(verifyingKey, signature, message, options) {
  return new VerifyingKey(verifyingKey).verify(signature, message, options);
}
