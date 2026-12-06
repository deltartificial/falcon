// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Shake256} from "./Shake256.sol";
import {NTTTables} from "./NTTTables.sol";

/// FN-DSA (FIPS 206) verification shared by FNDSA512 and FNDSA1024, for degree n = 2^logn with
/// logn 9 or 10. Accepts exactly the inputs `VerifyingKey.decode` and `verify` of src/verify.zig
/// accept; every input they reject, or refuse with an error, gives false. Nothing here reverts.
///
/// Verifying key: header logn, then h (NTT form) as n 14-bit little-endian values. Signature:
/// header 0x30 + logn, 40-byte nonce, compressed s2, zero padding. mu = SHAKE256(SHAKE256(vk) ||
/// 0 || len(ctx) || ctx || msg) for a raw message, with 1 and the hash OID before a pre-hash. The
/// point is SHAKE256(nonce || mu) read as little-endian 16-bit words, those below 61445 kept mod q.
///
/// Memory: the work runs on fixed addresses [0, workspaceEnd(n)), saved above the free memory
/// pointer on entry and restored on exit (Shake256.enter and leave).
library FNDSACore {
    uint256 internal constant LOGN_512 = 9;
    uint256 internal constant LOGN_1024 = 10;
    uint256 internal constant MU_SIZE = 64;
    uint256 internal constant CONTEXT_SIZE_MAX = 255;

    /// Where a message is: calldata, memory, or the 32 bytes of `source` itself.
    uint256 internal constant IN_CALLDATA = 0;
    uint256 internal constant IN_MEMORY = 1;
    uint256 internal constant IN_WORD = 2;

    uint256 private constant Q = 12289;
    uint256 private constant NONCE_SIZE = 40;
    uint256 private constant HASHED_KEY_SIZE = 64;
    uint256 private constant BODY_OFFSET = 41;
    /// 3q in each 64-bit lane.
    uint256 private constant BOUND = 0x0000000000009003000000000000900300000000000090030000000000009003;

    // Workspace after the Keccak state (Shake256.WORKSPACE_END). Polynomials hold coefficient i as
    // a big-endian 64-bit lane at byte 8 i, four to a word.
    uint256 internal constant MU = 0x960;
    uint256 internal constant BLOCK = 0xa00;
    uint256 internal constant FORWARD_TWIDDLES = 0xac0;

    /// h / n mod q in NTT form (n 16-bit big-endian values), then SHAKE256(vk): the key data.
    function key(uint256 n) internal pure returns (uint256) {
        return FORWARD_TWIDDLES + 2 * n;
    }

    function hashedKey(uint256 n) internal pure returns (uint256) {
        return FORWARD_TWIDDLES + 4 * n;
    }

    function polynomial(uint256 n) internal pure returns (uint256) {
        return FORWARD_TWIDDLES + 4 * n + HASHED_KEY_SIZE;
    }

    /// The point c; s2's encoded body before it. 0x240 bytes of slack for the sampler.
    function target(uint256 n) internal pure returns (uint256) {
        return FORWARD_TWIDDLES + 12 * n + HASHED_KEY_SIZE;
    }

    function workspaceEnd(uint256 n) internal pure returns (uint256) {
        return FORWARD_TWIDDLES + 20 * n + HASHED_KEY_SIZE + 0x240;
    }

    function publicKeySize(uint256 logn) internal pure returns (uint256) {
        return 1 + (7 << (logn - 2));
    }

    function signatureSize(uint256 logn) internal pure returns (uint256) {
        return logn == LOGN_512 ? 666 : 1280;
    }

    function keyDataSize(uint256 logn) internal pure returns (uint256) {
        return (2 << logn) + HASHED_KEY_SIZE;
    }

    /// |s1|^2 + |s2|^2 bound (mq.squared_norm_bound).
    function normBound(uint256 logn) internal pure returns (uint256) {
        return logn == LOGN_512 ? 34034726 : 70265242;
    }

    // ---- Hash identifiers -----------------------------------------------------------------------
    // A pre-hash is named by the last byte of its NIST OID, 2.16.840.1.101.3.4.2.x (the
    // identifiers of `HashIdentifier` in src/hash.zig), and has one digest length.

    uint8 internal constant SHA2_256 = 0x01;
    uint8 internal constant SHA2_384 = 0x02;
    uint8 internal constant SHA2_512 = 0x03;
    uint8 internal constant SHA2_512_256 = 0x06;
    uint8 internal constant SHA3_256 = 0x08;
    uint8 internal constant SHA3_384 = 0x09;
    uint8 internal constant SHA3_512 = 0x0a;
    uint8 internal constant SHAKE128 = 0x0b;
    uint8 internal constant SHAKE256 = 0x0c;

    /// DER of the OID 2.16.840.1.101.3.4.2 without its last byte, left-aligned.
    bytes32 private constant NIST_HASH_OID = 0x0609608648016503040200000000000000000000000000000000000000000000;
    uint256 internal constant OID_SIZE = 11;
    /// Digest length by identifier, one byte each from identifier 0 (0: unsupported).
    bytes32 private constant DIGEST_LENGTHS = 0x0020304000002000203040204000000000000000000000000000000000000000;

    /// The OID of `hashId`; false if the identifier is unknown or the digest length is not its own.
    function prehashOid(uint8 hashId, uint256 digestLength) internal pure returns (bool ok, bytes32 oid) {
        uint256 expected = uint8(DIGEST_LENGTHS[hashId % 32]);
        ok = hashId < 32 && expected != 0 && expected == digestLength;
        oid = NIST_HASH_OID | bytes32(uint256(hashId) << 168);
    }

    // ---- Entry points --------------------------------------------------------------------------

    /// Verifies `message` (`length` bytes at `source` in `location`) under the hash OID `oid`
    /// (left-aligned, `oidLength` bytes; 0 for a raw message) against an encoded key.
    function verify(
        uint256 logn,
        bytes calldata publicKey,
        uint256 source,
        uint256 length,
        uint256 location,
        bytes32 oid,
        uint256 oidLength,
        bytes calldata context,
        bytes calldata signature
    ) internal pure returns (bool ok) {
        if (!keyShape(logn, publicKey) || context.length > CONTEXT_SIZE_MAX || !signatureShape(logn, signature)) {
            return false;
        }
        enter(logn);
        if (loadKey(logn, publicKey)) {
            computeMu(logn, oid, oidLength, context, source, length, location);
            ok = verifySignature(logn, signature);
        }
        Shake256.leave();
    }

    /// As `verify`, against key data (`decodeKey`) stored as the code of `keyData` after one
    /// leading byte, as SSTORE2 writes it; false if `keyData` holds code of any other size.
    function verifyWithKeyData(
        uint256 logn,
        address keyData,
        uint256 source,
        uint256 length,
        uint256 location,
        bytes32 oid,
        uint256 oidLength,
        bytes calldata context,
        bytes calldata signature
    ) internal view returns (bool ok) {
        if (!keyDataShape(logn, keyData) || context.length > CONTEXT_SIZE_MAX || !signatureShape(logn, signature)) {
            return false;
        }
        enter(logn);
        copyKeyData(logn, keyData);
        computeMu(logn, oid, oidLength, context, source, length, location);
        ok = verifySignature(logn, signature);
        Shake256.leave();
    }

    /// Verifies against an external mu (hash identifier 0xFE): 64 bytes, else false.
    function verifyMu(uint256 logn, bytes calldata publicKey, bytes calldata mu, bytes calldata signature)
        internal
        pure
        returns (bool ok)
    {
        if (!keyShape(logn, publicKey) || mu.length != MU_SIZE || !signatureShape(logn, signature)) return false;
        enter(logn);
        if (loadKey(logn, publicKey)) {
            assembly {
                calldatacopy(MU, mu.offset, MU_SIZE)
            }
            ok = verifySignature(logn, signature);
        }
        Shake256.leave();
    }

    function verifyMuWithKeyData(uint256 logn, address keyData, bytes calldata mu, bytes calldata signature)
        internal
        view
        returns (bool ok)
    {
        if (!keyDataShape(logn, keyData) || mu.length != MU_SIZE || !signatureShape(logn, signature)) {
            return false;
        }
        enter(logn);
        copyKeyData(logn, keyData);
        assembly {
            calldatacopy(MU, mu.offset, MU_SIZE)
        }
        ok = verifySignature(logn, signature);
        Shake256.leave();
    }

    /// Decodes an encoded key into key data (h / n in NTT form, then SHAKE256(vk)); false and empty
    /// if the key does not decode.
    function decodeKey(uint256 logn, bytes calldata publicKey) internal pure returns (bool ok, bytes memory keyData) {
        if (!keyShape(logn, publicKey)) return (false, keyData);
        uint256 size = keyDataSize(logn);
        uint256 start = key(1 << logn);
        enter(logn);
        ok = loadKey(logn, publicKey);
        if (!ok) {
            Shake256.leave();
            return (false, keyData);
        }
        uint256 free = Shake256.free();
        assembly {
            keyData := free
            mstore(keyData, size)
            mcopy(add(keyData, 0x20), start, size)
        }
        Shake256.leave();
        assembly {
            mstore(0x40, add(keyData, add(0x20, size)))
        }
    }

    /// Saves the workspace (Shake256.enter) and writes the round constants once for every hash
    /// until Shake256.leave.
    function enter(uint256 logn) private pure {
        Shake256.enter(workspaceEnd(1 << logn));
        Shake256.loadConstants();
    }

    // ---- Shapes ---------------------------------------------------------------------------------

    /// The checks `verify` makes before any hashing: key, context and signature shapes.
    function verifyShape(uint256 logn, bytes calldata publicKey, bytes calldata context, bytes calldata signature)
        internal
        pure
        returns (bool)
    {
        return keyShape(logn, publicKey) && context.length <= CONTEXT_SIZE_MAX && signatureShape(logn, signature);
    }

    /// As `verifyShape`, for `verifyWithKeyData`.
    function verifyWithKeyDataShape(uint256 logn, address keyData, bytes calldata context, bytes calldata signature)
        internal
        view
        returns (bool)
    {
        return keyDataShape(logn, keyData) && context.length <= CONTEXT_SIZE_MAX && signatureShape(logn, signature);
    }

    function keyShape(uint256 logn, bytes calldata publicKey) internal pure returns (bool ok) {
        uint256 size = publicKeySize(logn);
        assembly {
            ok := and(eq(publicKey.length, size), eq(shr(248, calldataload(publicKey.offset)), logn))
        }
    }

    function signatureShape(uint256 logn, bytes calldata signature) internal pure returns (bool ok) {
        uint256 size = signatureSize(logn);
        assembly {
            ok := and(eq(signature.length, size), eq(shr(248, calldataload(signature.offset)), add(0x30, logn)))
        }
    }

    function keyDataShape(uint256 logn, address keyData) internal view returns (bool) {
        return keyData.code.length == 1 + keyDataSize(logn);
    }

    // ---- Key --------------------------------------------------------------------------------

    function copyKeyData(uint256 logn, address keyData) private view {
        uint256 start = key(1 << logn);
        uint256 size = keyDataSize(logn);
        assembly {
            extcodecopy(keyData, start, 1, size)
        }
    }

    /// Decodes h / n mod q into key(n) and hashes the key into hashedKey(n); false if a value of
    /// h is not below q. The length and header are checked (keyShape).
    function loadKey(uint256 logn, bytes calldata publicKey) internal pure returns (bool valid) {
        uint256 out = key(1 << logn);
        uint256 end = out + (2 << logn);
        // 1 / n mod q.
        uint256 scale = logn == LOGN_512 ? 12265 : 12277;
        assembly {
            // 28 bytes (16 values of 14 bits, little-endian) per word of h. A value at or above q
            // shows as a carry across its field's top when 2^14 - q is added to every field.
            let overflow := 0
            let source := add(publicKey.offset, 1)
            for {} lt(out, end) { out := add(out, 0x20) } {
                let bits := calldataload(source)
                bits := or(
                    shr(8, and(bits, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00)),
                    shl(8, and(bits, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff))
                )
                bits := or(
                    shr(16, and(bits, 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000)),
                    shl(16, and(bits, 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff))
                )
                bits := or(
                    shr(32, and(bits, 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000)),
                    shl(32, and(bits, 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff))
                )
                bits := or(
                    shr(64, and(bits, 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000)),
                    shl(64, and(bits, 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff))
                )
                bits := or(shr(128, bits), shl(128, bits))
                source := add(source, 28)
                overflow := or(
                    overflow,
                    and(
                        xor(
                            xor(add(bits, 0x3ffcfff3ffcfff3ffcfff3ffcfff3ffcfff3ffcfff3ffcfff3ffcfff), bits),
                            0x3ffcfff3ffcfff3ffcfff3ffcfff3ffcfff3ffcfff3ffcfff3ffcfff
                        ),
                        0x100040010004001000400100040010004001000400100040010004000
                    )
                )
                mstore(
                    out,
                    or(
                        or(
                            or(
                                or(
                                    shl(240, mulmod(and(bits, 0x3fff), scale, Q)),
                                    shl(224, mulmod(and(shr(14, bits), 0x3fff), scale, Q))
                                ),
                                or(
                                    shl(208, mulmod(and(shr(28, bits), 0x3fff), scale, Q)),
                                    shl(192, mulmod(and(shr(42, bits), 0x3fff), scale, Q))
                                )
                            ),
                            or(
                                or(
                                    shl(176, mulmod(and(shr(56, bits), 0x3fff), scale, Q)),
                                    shl(160, mulmod(and(shr(70, bits), 0x3fff), scale, Q))
                                ),
                                or(
                                    shl(144, mulmod(and(shr(84, bits), 0x3fff), scale, Q)),
                                    shl(128, mulmod(and(shr(98, bits), 0x3fff), scale, Q))
                                )
                            )
                        ),
                        or(
                            or(
                                or(
                                    shl(112, mulmod(and(shr(112, bits), 0x3fff), scale, Q)),
                                    shl(96, mulmod(and(shr(126, bits), 0x3fff), scale, Q))
                                ),
                                or(
                                    shl(80, mulmod(and(shr(140, bits), 0x3fff), scale, Q)),
                                    shl(64, mulmod(and(shr(154, bits), 0x3fff), scale, Q))
                                )
                            ),
                            or(
                                or(
                                    shl(48, mulmod(and(shr(168, bits), 0x3fff), scale, Q)),
                                    shl(32, mulmod(and(shr(182, bits), 0x3fff), scale, Q))
                                ),
                                or(
                                    shl(16, mulmod(and(shr(196, bits), 0x3fff), scale, Q)),
                                    mulmod(and(shr(210, bits), 0x3fff), scale, Q)
                                )
                            )
                        )
                    )
                )
            }
            valid := iszero(overflow)
        }
        if (!valid) return false;
        uint256 length = publicKey.length;
        uint256 buffer = Shake256.free();
        assembly {
            calldatacopy(buffer, publicKey.offset, length)
        }
        Shake256.reset();
        Shake256.absorb(buffer, Shake256.pad(buffer, length));
        Shake256.squeeze64(hashedKey(1 << logn));
    }

    // ---- mu ---------------------------------------------------------------------------------

    /// mu = SHAKE256(hashed key || prehashed || len(ctx) || ctx || [oid] || message), at MU.
    function computeMu(
        uint256 logn,
        bytes32 oid,
        uint256 oidLength,
        bytes calldata context,
        uint256 source,
        uint256 length,
        uint256 location
    ) internal pure {
        uint256 buffer = Shake256.free();
        uint256 hashed = hashedKey(1 << logn);
        uint256 frameAddress = Shake256.FRAME;
        uint256 total;
        assembly {
            mcopy(buffer, hashed, 64)
            mstore8(add(buffer, 64), gt(oidLength, 0))
            mstore8(add(buffer, 65), context.length)
            total := 66
            calldatacopy(add(buffer, total), context.offset, context.length)
            total := add(total, context.length)
            mstore(add(buffer, total), oid)
            total := add(total, oidLength)
            let destination := add(buffer, total)
            switch location
            case 0 { calldatacopy(destination, source, length) }
            case 1 {
                // [0, savedLength) of memory is at `saved` while the workspace is live.
                let frame := mload(frameAddress)
                let savedLength := and(frame, 0xffffffff)
                if lt(source, savedLength) {
                    let part := sub(savedLength, source)
                    if gt(part, length) { part := length }
                    mcopy(destination, add(shr(128, frame), source), part)
                    destination := add(destination, part)
                    source := add(source, part)
                    length := sub(length, part)
                    total := add(total, part)
                }
                mcopy(destination, source, length)
            }
            default { mstore(destination, source) }
            total := add(total, length)
        }
        Shake256.reset();
        Shake256.absorb(buffer, Shake256.pad(buffer, total));
        Shake256.squeeze64(MU);
    }

    // ---- Signature --------------------------------------------------------------------------

    /// The signature (length and header checked: signatureShape) against the key data at key(n)
    /// and mu at MU.
    function verifySignature(uint256 logn, bytes calldata signature) internal pure returns (bool) {
        uint256 n = 1 << logn;
        (bool decoded, uint256 normS2) = decodeS2(logn, signature);
        if (!decoded) return false;
        hashToPoint(n, signature);
        NTTTables.write(FORWARD_TWIDDLES, n);
        nttForward(n);
        multiplyAcross(n);
        nttInverse(n);
        return normAccepts(logn, normS2);
    }

    /// Decodes the compressed s2 into polynomial(n) (mod q) and returns its squared norm; false on
    /// any encoding the Zig decoder rejects. The body is read as one little-endian bit stream (zero
    /// past its end), 24 bytes at a time: a coefficient is a sign bit, 7 low bits, then as many
    /// zeros as its high part and a one. A high part above 6 or a magnitude above 840 fails, as
    /// does -0; after the last coefficient every remaining bit must be zero.
    function decodeS2(uint256 logn, bytes calldata signature) internal pure returns (bool ok, uint256 norm) {
        uint256 n = 1 << logn;
        uint256 bodySize = signatureSize(logn) - BODY_OFFSET;
        uint256 body = target(n);
        // The body, then zeros, at target(n) (free until hashToPoint).
        assembly {
            calldatacopy(body, add(signature.offset, BODY_OFFSET), bodySize)
            mstore(add(body, bodySize), 0)
            mstore(add(body, add(bodySize, 0x20)), 0)
        }
        return decodeBody(body, body + bodySize, polynomial(n), polynomial(n) + 8 * n);
    }

    /// Zeros before the lowest one of a 7-bit value, by (its lowest set bit) mod 11; none: 0xff.
    uint256 private constant ZEROS_BEFORE_ONE = 0xff00010002040000030605000000000000000000000000000000000000000000;

    /// Per 64-bit lane: 2^32 - 841, 2^32 - 1, bit 32.
    uint256 private constant ABOVE_840 = 0x00000000fffffcb700000000fffffcb700000000fffffcb700000000fffffcb7;
    uint256 private constant NONZERO = 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff;
    uint256 private constant LANE_BIT_32 = 0x0000000100000000000000010000000000000001000000000000000100000000;

    function decodeBody(uint256 source, uint256 bodyEnd, uint256 out, uint256 end)
        private
        pure
        returns (bool ok, uint256 norm)
    {
        assembly {
            function swapBytes(v) -> r {
                r := or(
                    shr(8, and(v, 0xff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00)),
                    shl(8, and(v, 0x00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff))
                )
                r := or(
                    shr(16, and(r, 0xffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000)),
                    shl(16, and(r, 0x0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff0000ffff))
                )
                r := or(
                    shr(32, and(r, 0xffffffff00000000ffffffff00000000ffffffff00000000ffffffff00000000)),
                    shl(32, and(r, 0x00000000ffffffff00000000ffffffff00000000ffffffff00000000ffffffff))
                )
                r := or(
                    shr(64, and(r, 0xffffffffffffffff0000000000000000ffffffffffffffff0000000000000000)),
                    shl(64, and(r, 0x0000000000000000ffffffffffffffff0000000000000000ffffffffffffffff))
                )
                r := or(shr(128, r), shl(128, r))
            }
            let bits := 0
            let available := 0
            let malformed := 0
            // Four coefficients per word, each a 64-bit lane.
            for {} lt(out, end) { out := add(out, 0x20) } {
                // A valid coefficient takes at most 15 bits: 60 for the word.
                if lt(available, 60) {
                    bits := or(
                        bits,
                        shl(
                            available,
                            and(swapBytes(mload(source)), 0xffffffffffffffffffffffffffffffffffffffffffffffff)
                        )
                    )
                    source := add(source, 24)
                    available := add(available, 192)
                }
                let magnitudes := 0
                let signs := 0
                {
                    let high := and(shr(8, bits), 0x7f)
                    high := byte(mod(and(high, sub(0, high)), 11), ZEROS_BEFORE_ONE)
                    magnitudes := or(shl(64, magnitudes), or(and(shr(1, bits), 0x7f), shl(7, high)))
                    signs := or(shl(64, signs), and(bits, 1))
                    high := add(high, 9)
                    bits := shr(high, bits)
                    available := sub(available, high)
                }
                {
                    let high := and(shr(8, bits), 0x7f)
                    high := byte(mod(and(high, sub(0, high)), 11), ZEROS_BEFORE_ONE)
                    magnitudes := or(shl(64, magnitudes), or(and(shr(1, bits), 0x7f), shl(7, high)))
                    signs := or(shl(64, signs), and(bits, 1))
                    high := add(high, 9)
                    bits := shr(high, bits)
                    available := sub(available, high)
                }
                {
                    let high := and(shr(8, bits), 0x7f)
                    high := byte(mod(and(high, sub(0, high)), 11), ZEROS_BEFORE_ONE)
                    magnitudes := or(shl(64, magnitudes), or(and(shr(1, bits), 0x7f), shl(7, high)))
                    signs := or(shl(64, signs), and(bits, 1))
                    high := add(high, 9)
                    bits := shr(high, bits)
                    available := sub(available, high)
                }
                {
                    let high := and(shr(8, bits), 0x7f)
                    high := byte(mod(and(high, sub(0, high)), 11), ZEROS_BEFORE_ONE)
                    magnitudes := or(shl(64, magnitudes), or(and(shr(1, bits), 0x7f), shl(7, high)))
                    signs := or(shl(64, signs), and(bits, 1))
                    high := add(high, 9)
                    bits := shr(high, bits)
                    available := sub(available, high)
                }
                // A magnitude above 840, or -0, in any lane.
                malformed := or(
                    malformed,
                    and(or(add(magnitudes, ABOVE_840), and(shl(32, signs), not(add(magnitudes, NONZERO)))), LANE_BIT_32)
                )
                // Sum of the squares: the top lane of the product with the lane-reversed word.
                norm := add(
                    norm,
                    shr(
                        192,
                        mul(
                            magnitudes,
                            or(
                                or(shl(192, magnitudes), shr(192, magnitudes)),
                                or(
                                    and(shl(64, magnitudes), 0xffffffffffffffff00000000000000000000000000000000),
                                    and(shr(64, magnitudes), 0xffffffffffffffff0000000000000000)
                                )
                            )
                        )
                    )
                )
                // m, or q - m when negative.
                mstore(
                    out,
                    add(magnitudes, and(mul(signs, 0xffffffffffffffff), sub(mul(Q, LANE_ONES), shl(1, magnitudes))))
                )
            }
            malformed := or(malformed, bits)
            for {} lt(source, bodyEnd) { source := add(source, 0x20) } {
                malformed := or(malformed, mload(source))
            }
            ok := iszero(malformed)
        }
    }

    /// c = HashToPoint(nonce, mu) into target(n), 64-bit lanes.
    function hashToPoint(uint256 n, bytes calldata signature) internal pure {
        assembly {
            calldatacopy(BLOCK, add(signature.offset, 1), NONCE_SIZE)
            mcopy(add(BLOCK, NONCE_SIZE), MU, MU_SIZE)
        }
        Shake256.reset();
        Shake256.pad(BLOCK, NONCE_SIZE + MU_SIZE);
        Shake256.xorBlock(BLOCK);
        Shake256.permute();
        uint256 out = target(n);
        uint256 filled = sample(out, 0);
        while (filled < n) {
            Shake256.permute();
            filled = sample(out, filled);
        }
    }

    /// Reads the 68 16-bit words of the rate; keeps those below 61445, mod q. Writes past n land
    /// in the slack after target(n).
    function sample(uint256 out, uint256 filled) private pure returns (uint256 count) {
        assembly {
            count := filled
            for { let lane := 0 } lt(lane, 0x220) { lane := add(lane, 0x20) } {
                let v := mload(lane)
                let s := and(v, 0xffff)
                mstore(add(out, shl(3, count)), shl(192, mod(s, Q)))
                count := add(count, lt(s, 61445))
                s := and(shr(16, v), 0xffff)
                mstore(add(out, shl(3, count)), shl(192, mod(s, Q)))
                count := add(count, lt(s, 61445))
                s := and(shr(32, v), 0xffff)
                mstore(add(out, shl(3, count)), shl(192, mod(s, Q)))
                count := add(count, lt(s, 61445))
                s := and(shr(48, v), 0xffff)
                mstore(add(out, shl(3, count)), shl(192, mod(s, Q)))
                count := add(count, lt(s, 61445))
            }
        }
    }

    // ---- NTT --------------------------------------------------------------------------------
    // Four coefficients per word; the butterflies at distances n / 2 to 4 run on whole words with
    // a per-lane Barrett reduction, x - floor(x * BARRETT / 2^40) q, which leaves each lane below 3q
    // for x below 2^37.5 (no lane product past 64 bits). Lanes stay lazy (unreduced) between
    // levels. Only the forward twiddles are written: the inverse one k of level m is
    // q - forward[3m - 1 - k], so an inverse butterfly multiplies (b - a) by forward[3m - 1 - k].

    uint256 private constant BARRETT = 89471204;
    uint256 private constant MASK_24 = 0x0000000000ffffff0000000000ffffff0000000000ffffff0000000000ffffff;
    uint256 private constant LANE_ONES = 0x0000000000000001000000000000000100000000000000010000000000000001;

    /// Forward NTT levels at distances n / 2 to 4 (Cooley-Tukey, as mq.toNtt), two levels per pass
    /// over four words: (256, 128), (64, 32), (16, 8), then 4 alone for n = 512; (512, 256) to
    /// (8, 4) for n = 1024. Each level adds at most 3q to a lane: below 25q at the end.
    function nttForward(uint256 n) internal pure {
        uint256 start = polynomial(n);
        assembly {
            let blocks := 1
            for {} lt(blocks, shr(3, n)) { blocks := shl(2, blocks) } {
                let half := div(shl(1, n), blocks)
                let pointer := start
                for { let i := blocks } lt(i, shl(1, blocks)) { i := add(i, 1) } {
                    let s := shr(240, mload(add(FORWARD_TWIDDLES, shl(1, i))))
                    let pair := mload(add(FORWARD_TWIDDLES, shl(2, i)))
                    for { let end := add(pointer, half) } lt(pointer, end) { pointer := add(pointer, 0x20) } {
                        let a := mload(pointer)
                        let b := mload(add(pointer, half))
                        let x := mul(mload(add(pointer, shl(1, half))), s)
                        x := sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q))
                        let c := sub(add(a, BOUND), x)
                        a := add(a, x)
                        x := mul(mload(add(pointer, mul(3, half))), s)
                        x := sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q))
                        let d := sub(add(b, BOUND), x)
                        b := add(b, x)
                        x := mul(b, shr(240, pair))
                        x := sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q))
                        mstore(pointer, add(a, x))
                        mstore(add(pointer, half), sub(add(a, BOUND), x))
                        x := mul(d, and(shr(224, pair), 0xffff))
                        x := sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q))
                        mstore(add(pointer, shl(1, half)), add(c, x))
                        mstore(add(pointer, mul(3, half)), sub(add(c, BOUND), x))
                    }
                    pointer := add(pointer, mul(3, half))
                }
            }
            if eq(blocks, shr(3, n)) {
                let pointer := start
                for { let i := blocks } lt(i, shl(1, blocks)) { i := add(i, 1) } {
                    let a := mload(pointer)
                    let x := mul(mload(add(pointer, 0x20)), shr(240, mload(add(FORWARD_TWIDDLES, shl(1, i)))))
                    x := sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q))
                    mstore(pointer, add(a, x))
                    mstore(add(pointer, 0x20), sub(add(a, BOUND), x))
                    pointer := add(pointer, 0x40)
                }
            }
        }
    }

    /// Per word: forward levels at distances 2 and 1, the product by h / n, inverse levels at
    /// distances 1 and 2, with mulmod. Lanes out below 4q.
    function multiplyAcross(uint256 n) internal pure {
        uint256 start = polynomial(n);
        uint256 h = key(n);
        assembly {
            let quarter := shr(2, n)
            for { let w := 0 } lt(w, quarter) { w := add(w, 1) } {
                let word := mload(add(start, shl(5, w)))
                let a0 := shr(192, word)
                let a1 := and(shr(128, word), 0xffffffffffffffff)
                let a2 := and(shr(64, word), 0xffffffffffffffff)
                let a3 := and(word, 0xffffffffffffffff)
                // forward[n / 4 + w], then forward[n / 2 + 2w] and forward[n / 2 + 2w + 1].
                let s := shr(240, mload(add(FORWARD_TWIDDLES, shl(1, add(quarter, w)))))
                let x := mulmod(a2, s, Q)
                a2 := add(a0, sub(Q, x))
                a0 := add(a0, x)
                x := mulmod(a3, s, Q)
                a3 := add(a1, sub(Q, x))
                a1 := add(a1, x)
                let pair := mload(add(FORWARD_TWIDDLES, shl(2, add(quarter, w))))
                x := mulmod(a1, shr(240, pair), Q)
                a1 := add(a0, sub(Q, x))
                a0 := add(a0, x)
                x := mulmod(a3, and(shr(224, pair), 0xffff), Q)
                a3 := add(a2, sub(Q, x))
                a2 := add(a2, x)
                pair := mload(add(h, shl(3, w)))
                a0 := mulmod(a0, shr(240, pair), Q)
                a1 := mulmod(a1, and(shr(224, pair), 0xffff), Q)
                a2 := mulmod(a2, and(shr(208, pair), 0xffff), Q)
                a3 := mulmod(a3, and(shr(192, pair), 0xffff), Q)
                // Inverse at distance 1: forward[n - 2 - 2w] and forward[n - 1 - 2w].
                pair := mload(add(FORWARD_TWIDDLES, sub(shl(1, n), add(4, shl(2, w)))))
                x := add(a0, a1)
                a1 := mulmod(add(a1, sub(Q, a0)), and(shr(224, pair), 0xffff), Q)
                a0 := x
                x := add(a2, a3)
                a3 := mulmod(add(a3, sub(Q, a2)), shr(240, pair), Q)
                a2 := x
                // Inverse at distance 2: forward[n / 2 - 1 - w].
                s := shr(240, mload(add(FORWARD_TWIDDLES, sub(n, add(2, shl(1, w))))))
                x := add(a0, a2)
                a2 := mulmod(add(a2, sub(24578, a0)), s, Q)
                a0 := x
                x := add(a1, a3)
                a3 := mulmod(add(a3, sub(Q, a1)), s, Q)
                a1 := x
                mstore(add(start, shl(5, w)), or(or(shl(192, a0), shl(128, a1)), or(shl(64, a2), a3)))
            }
        }
    }

    /// Inverse NTT levels at distances 4 to n / 2 (Gentleman-Sande, as mq.fromNtt without the
    /// halving; the 1/n is in the key): 4, then (8, 16), (32, 64), (128, 256) for n = 512; (4, 8) to
    /// (256, 512) for n = 1024. Inputs are below 4q; each level doubles the bound, which it adds
    /// before subtracting: the largest product is below 1024 q^2 < 2^37.2, the output below n q.
    function nttInverse(uint256 n) internal pure {
        uint256 start = polynomial(n);
        assembly {
            let bound := mul(LANE_ONES, mul(4, Q))
            // Levels at distances 4 .. n / 2: one alone first when their number is odd (n = 512).
            let blocks := shr(4, n)
            if eq(n, 512) {
                let pointer := start
                // Level n / 8: forward[3n / 8 - 1 - i].
                for { let i := shr(3, n) } lt(i, shr(2, n)) { i := add(i, 1) } {
                    let a := mload(pointer)
                    let b := mload(add(pointer, 0x20))
                    mstore(pointer, add(a, b))
                    let x :=
                        mul(
                            sub(add(b, bound), a),
                            shr(240, mload(add(FORWARD_TWIDDLES, shl(1, sub(sub(mul(3, shr(3, n)), 1), i)))))
                        )
                    mstore(add(pointer, 0x20), sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q)))
                    pointer := add(pointer, 0x40)
                }
                bound := shl(1, bound)
                blocks := shr(5, n)
            }
            for {} blocks { blocks := shr(2, blocks) } {
                let quarter := div(shl(1, n), blocks)
                let pointer := start
                for { let i := blocks } lt(i, shl(1, blocks)) { i := add(i, 1) } {
                    // forward[6 blocks - 2 - 2i] (for inverse 2i + 1), forward[6 blocks - 1 - 2i]
                    // (inverse 2i) in the top 32 bits; forward[3 blocks - 1 - i] (inverse i) in the low 16.
                    let twiddles :=
                        or(
                            and(
                                mload(add(FORWARD_TWIDDLES, sub(mul(12, blocks), add(4, shl(2, i))))),
                                0xffffffff00000000000000000000000000000000000000000000000000000000
                            ),
                            shr(240, mload(add(FORWARD_TWIDDLES, sub(mul(6, blocks), add(2, shl(1, i))))))
                        )
                    for { let end := add(pointer, quarter) } lt(pointer, end) { pointer := add(pointer, 0x20) } {
                        let a := mload(pointer)
                        let b := mload(add(pointer, quarter))
                        let x := mul(sub(add(b, bound), a), and(shr(224, twiddles), 0xffff))
                        a := add(a, b)
                        b := sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q))
                        let c := mload(add(pointer, shl(1, quarter)))
                        let d := mload(add(pointer, mul(3, quarter)))
                        x := mul(sub(add(d, bound), c), shr(240, twiddles))
                        c := add(c, d)
                        d := sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q))
                        mstore(pointer, add(a, c))
                        x := mul(sub(add(c, shl(1, bound)), a), and(twiddles, 0xffff))
                        mstore(add(pointer, shl(1, quarter)), sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q)))
                        mstore(add(pointer, quarter), add(b, d))
                        x := mul(sub(add(d, shl(1, bound)), b), and(twiddles, 0xffff))
                        mstore(add(pointer, mul(3, quarter)), sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q)))
                    }
                    pointer := add(pointer, mul(3, quarter))
                }
                bound := shl(2, bound)
            }
        }
    }

    /// s1 = c - s2 h: every centred coefficient within 840, s2 nonzero, and |s1|^2 + |s2|^2 at most
    /// normBound (mq.squaredNormBounded and verifyMu). Four lanes at a time: offset by n q (above
    /// every lane of the inverse NTT's output), reduced (Barrett, at most q for a lane below
    /// (n + 1) q < 2^40 / 1820 as 2^40 = BARRETT q + 1820, then one conditional subtraction of q),
    /// folded to |s1| (q - r above (q - 1) / 2), checked against 840 through bit 32, and squared
    /// and summed at once as the top lane of the product with the lane-reversed word.
    function normAccepts(uint256 logn, uint256 normS2) internal pure returns (bool accepted) {
        uint256 n = 1 << logn;
        uint256 c = target(n);
        uint256 product = polynomial(n);
        uint256 bound = normBound(logn);
        uint256 offset = n * Q * LANE_ONES;
        assembly {
            let sum := 0
            let large := 0
            for { let w := 0 } lt(w, shl(3, n)) { w := add(w, 0x20) } {
                let x := sub(add(mload(add(c, w)), offset), mload(add(product, w)))
                x := sub(x, mul(and(shr(40, mul(x, BARRETT)), MASK_24), Q))
                // Lanes equal to q (bit 32 of r + 2^32 - q).
                x := sub(
                    x,
                    mul(
                        and(
                            shr(32, add(x, 0x00000000ffffcfff00000000ffffcfff00000000ffffcfff00000000ffffcfff)),
                            LANE_ONES
                        ),
                        Q
                    )
                )
                // Lanes above (q - 1) / 2 become q - r.
                let upper :=
                    mul(
                        and(
                            shr(32, add(x, 0x00000000ffffe7ff00000000ffffe7ff00000000ffffe7ff00000000ffffe7ff)),
                            LANE_ONES
                        ),
                        0xffffffffffffffff
                    )
                x := or(
                    and(x, not(upper)),
                    and(sub(0x0000000000003001000000000000300100000000000030010000000000003001, x), upper)
                )
                large := or(large, add(x, 0x00000000fffffcb700000000fffffcb700000000fffffcb700000000fffffcb7))
                let reversed :=
                    or(
                        or(shl(192, x), shr(192, x)),
                        or(
                            and(shl(64, x), 0xffffffffffffffff00000000000000000000000000000000),
                            and(shr(64, x), 0xffffffffffffffff0000000000000000)
                        )
                    )
                sum := add(sum, shr(192, mul(x, reversed)))
            }
            large := and(large, 0x0000000100000000000000010000000000000001000000000000000100000000)
            accepted := and(iszero(large), and(gt(normS2, 0), iszero(gt(add(sum, normS2), bound))))
        }
    }
}
