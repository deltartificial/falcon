export declare const SEED_SIZE: 32;
export declare const RANDOMNESS_SIZE: 40;
export declare const CONTEXT_SIZE_MAX: 255;
export declare const EXTERNAL_MU_SIZE: 64;

export declare const HashId: Readonly<{
  RAW: 0x00;
  SHA256: 0x01;
  SHA384: 0x02;
  SHA512: 0x03;
  SHA512_256: 0x06;
  SHA3_256: 0x08;
  SHA3_384: 0x09;
  SHA3_512: 0x0a;
  SHAKE128: 0x0b;
  SHAKE256: 0x0c;
  EXTERNAL_MU: 0xfe;
}>;
export type HashId = (typeof HashId)[keyof typeof HashId];

export declare const Status: Readonly<{
  OK: 0;
  INVALID_ARGUMENT: -1;
  BUFFER_LENGTH: -2;
  ALIGNMENT: -3;
  NOT_DECODED: -4;
  INVALID_SIGNING_KEY: -5;
  INVALID_VERIFYING_KEY: -6;
  INVALID_SIGNATURE: -7;
  CONTEXT_TOO_LONG: -8;
  INVALID_MESSAGE: -9;
  SIGNING_FAILED: -10;
  FAULT_DETECTED: -11;
}>;
export type Status = (typeof Status)[keyof typeof Status];

export type Degree = 512 | 1024;
export type Bytes = Uint8Array | ArrayBufferView | ArrayBuffer | string;

export declare class FalconError extends Error {
  readonly status: Status;
  readonly code: keyof typeof Status;
}

/** Loads fn_dsa.wasm (by default next to this module); call once before anything else. */
export declare function init(
  source?: URL | string | BufferSource | WebAssembly.Module,
): Promise<void>;

export declare function sizes(degree: Degree): {
  signingKey: number;
  verifyingKey: number;
  signature: number;
};

export interface VerifyOptions {
  context?: Bytes;
  hashId?: HashId;
}

export interface SignOptions extends VerifyOptions {
  /** 40 fresh random bytes; crypto.getRandomValues when absent. */
  randomness?: Bytes;
}

/** An encoded verifying key; each verify decodes it. */
export declare class VerifyingKey {
  constructor(encoded: Bytes);
  readonly degree: Degree;
  readonly bytes: Uint8Array;
  /** True when valid, false when not; throws FalconError for a bad argument. */
  verify(signature: Bytes, message: Bytes, options?: VerifyOptions): boolean;
  /** This key decoded once into WebAssembly memory, until the Verifier's free(). */
  verifier(): Verifier;
}

/** A verifying key decoded into WebAssembly memory (4 KiB); free() releases it. */
export declare class Verifier {
  constructor(encoded: Bytes);
  readonly degree: Degree;
  /** As VerifyingKey.verify; throws FalconError (NOT_DECODED) after free(). */
  verify(signature: Bytes, message: Bytes, options?: VerifyOptions): boolean;
  free(): void;
  [Symbol.dispose](): void;
}

/** An encoded signing key; each signature decodes it and wipes the decoded key. */
export declare class SigningKey {
  constructor(encoded: Bytes);
  readonly degree: Degree;
  readonly bytes: Uint8Array;
  verifyingKey(): VerifyingKey;
  sign(message: Bytes, options?: SignOptions): Uint8Array;
  /** This key decoded once into WebAssembly memory, until the Signer's free(). */
  signer(): Signer;
  /** Wipes the encoded key; signing afterwards throws FalconError (NOT_DECODED). */
  clear(): void;
  [Symbol.dispose](): void;
}

/**
 * A signing key decoded into WebAssembly memory (120 KiB), for many signatures; free() wipes and
 * releases it (as does garbage collection, at some later time, when free() was not called).
 */
export declare class Signer {
  constructor(encoded: Bytes);
  readonly degree: Degree;
  verifyingKey(): VerifyingKey;
  /** As SigningKey.sign; throws FalconError (NOT_DECODED) after free(). */
  sign(message: Bytes, options?: SignOptions): Uint8Array;
  free(): void;
  [Symbol.dispose](): void;
}

/** Key pair from a 32-byte seed; crypto.getRandomValues when absent. */
export declare function keygen(
  degree?: Degree,
  seed?: Bytes,
): { signingKey: SigningKey; verifyingKey: VerifyingKey };

/** The encoded keys of keygen(degree, seed), not decoded; the caller wipes signingKey. */
export declare function keygenEncoded(
  degree?: Degree,
  seed?: Bytes,
): { signingKey: Uint8Array; verifyingKey: Uint8Array };

export declare function verify(
  verifyingKey: Bytes,
  signature: Bytes,
  message: Bytes,
  options?: VerifyOptions,
): boolean;
