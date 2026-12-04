// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Shake256} from "./Shake256.sol";
import {FalconTables} from "./FalconTables.sol";

/// FN-DSA-512 (Falcon-512, FIPS 206) verification, accepting and rejecting exactly as
/// `VerifyingKey.decode` and `verify` of src/verify.zig on every input of degree 512; keys of
/// other degrees are rejected with `InvalidKey`.
///
/// Verifying key: header 0x09, then h (in NTT form) as 512 14-bit little-endian values. Signature:
/// header 0x39, 40-byte nonce, compressed s2, zero padding to 666 bytes. mu = SHAKE256(SHAKE256(vk)
/// || 0 || len(ctx) || ctx || msg) for a raw message, with 1 and the hash OID before a pre-hash;
/// hash identifier 0xFE takes mu itself as the message. The point is SHAKE256(nonce || mu) read as
/// little-endian 16-bit words, those below 61445 kept mod q.
///
/// Memory: the work runs on fixed addresses [0, WORKSPACE_END), saved above the free memory
/// pointer on entry and restored on exit. Inputs are calldata.
library Falcon512 {
    error InvalidKey();
    error ContextTooLong();
    error InvalidExternalMu();
    error InvalidHashIdentifier();

    uint256 internal constant VERIFYING_KEY_SIZE = 897;
    uint256 internal constant SIGNATURE_SIZE = 666;
    /// h / 512 mod q in NTT form (512 16-bit big-endian values), then SHAKE256(vk), 64 bytes.
    uint256 internal constant KEY_DATA_SIZE = 1088;

    uint256 internal constant RAW = 0;
    uint256 internal constant PREHASHED = 1;
    uint256 internal constant EXTERNAL_MU = 2;

    uint256 private constant Q = 12289;
    uint256 private constant NONCE_SIZE = 40;
    uint256 private constant BODY_SIZE = 625;
    uint256 private constant CONTEXT_SIZE_MAX = 255;

    // Workspace, after the Keccak state (Shake256.WORKSPACE_END). Polynomials hold coefficient i
    // as a big-endian 64-bit lane at byte 8 i, four to a word.
    uint256 internal constant FORWARD_TWIDDLES = 0x960;
    uint256 internal constant INVERSE_TWIDDLES = 0xd60;
    uint256 internal constant POLYNOMIAL = 0x1160;
    uint256 internal constant TARGET = 0x2180;
    uint256 internal constant KEY = 0x33c0;
    uint256 internal constant HASHED_KEY = 0x37c0;
    uint256 internal constant MU = 0x3800;
    uint256 internal constant BLOCK = 0x38a0;
    uint256 internal constant WORKSPACE_END = 0x3960;

    // ---- Entry points ----------------------------------------------------------------------

    /// Verifies a raw message.
    function verify(
        bytes calldata verifyingKey,
        bytes calldata signature,
        bytes calldata context,
        bytes calldata message
    ) internal pure returns (bool) {
        return verifyEncoded(verifyingKey, signature, context, RAW, msg.data[0:0], message);
    }

    /// Verifies under a hash identifier, as `HashIdentifier.oid`: 0x00 raw, 0xFE external mu
    /// (`message` is mu, 64 bytes), anything else the DER OID of the pre-hash.
    function verify(
        bytes calldata verifyingKey,
        bytes calldata signature,
        bytes calldata context,
        bytes calldata hashIdentifier,
        bytes calldata message
    ) internal pure returns (bool) {
        return verifyEncoded(verifyingKey, signature, context, kindOf(hashIdentifier), hashIdentifier, message);
    }

    /// Verifies against a precomputed mu (hash identifier 0xFE).
    function verifyMu(bytes calldata verifyingKey, bytes calldata signature, bytes calldata mu)
        internal
        pure
        returns (bool)
    {
        return verifyEncoded(verifyingKey, signature, msg.data[0:0], EXTERNAL_MU, msg.data[0:0], mu);
    }

    /// Verifies with key data (KEY_DATA_SIZE bytes from `decodeKey`) stored as the code of
    /// `keyData` after one leading byte, as SSTORE2 writes it. `kind`: RAW, PREHASHED (with
    /// `hashIdentifier`, see `kindOf`) or EXTERNAL_MU.
    function verifyWithKeyData(
        address keyData,
        bytes calldata signature,
        bytes calldata context,
        uint256 kind,
        bytes calldata hashIdentifier,
        bytes calldata message
    ) internal view returns (bool ok) {
        Shake256.enter(WORKSPACE_END);
        assembly {
            extcodecopy(keyData, KEY, 1, KEY_DATA_SIZE)
        }
        ok = verifyLoaded(signature, context, kind, hashIdentifier, message);
        Shake256.leave();
    }

    /// Decodes a verifying key into key data: h / 512 in NTT form and SHAKE256(vk).
    function decodeKey(bytes calldata verifyingKey) internal pure returns (bytes memory keyData) {
        Shake256.enter(WORKSPACE_END);
        loadKey(verifyingKey);
        uint256 free = Shake256.free();
        assembly {
            keyData := free
            mstore(keyData, KEY_DATA_SIZE)
            mcopy(add(keyData, 0x20), KEY, KEY_DATA_SIZE)
        }
        Shake256.leave();
        assembly {
            mstore(0x40, add(keyData, add(0x20, KEY_DATA_SIZE)))
        }
    }

    function kindOf(bytes calldata hashIdentifier) internal pure returns (uint256) {
        if (hashIdentifier.length == 0) revert InvalidHashIdentifier();
        if (hashIdentifier.length == 1 && hashIdentifier[0] == 0x00) return RAW;
        if (hashIdentifier.length == 1 && hashIdentifier[0] == 0xfe) return EXTERNAL_MU;
        return PREHASHED;
    }

    function verifyEncoded(
        bytes calldata verifyingKey,
        bytes calldata signature,
        bytes calldata context,
        uint256 kind,
        bytes calldata hashIdentifier,
        bytes calldata message
    ) private pure returns (bool ok) {
        Shake256.enter(WORKSPACE_END);
        loadKey(verifyingKey);
        ok = verifyLoaded(signature, context, kind, hashIdentifier, message);
        Shake256.leave();
    }

    /// With the key data at KEY: mu, then the signature.
    function verifyLoaded(
        bytes calldata signature,
        bytes calldata context,
        uint256 kind,
        bytes calldata hashIdentifier,
        bytes calldata message
    ) internal pure returns (bool) {
        loadMu(context, kind, hashIdentifier, message);
        return verifySignature(signature);
    }

    /// Checks the context and external mu, and writes mu at MU.
    function loadMu(bytes calldata context, uint256 kind, bytes calldata hashIdentifier, bytes calldata message)
        internal
        pure
    {
        if (context.length > CONTEXT_SIZE_MAX) revertWith(ContextTooLong.selector);
        if (kind == EXTERNAL_MU) {
            if (message.length != 64) revertWith(InvalidExternalMu.selector);
            assembly {
                calldatacopy(MU, message.offset, 64)
            }
        } else {
            computeMu(context, kind, hashIdentifier, message);
        }
    }

    /// Reverts from inside the workspace (Solidity's own revert would read the free memory pointer).
    function revertWith(bytes4 selector) private pure {
        assembly {
            mstore(0, selector)
            revert(0, 4)
        }
    }

    // ---- Key --------------------------------------------------------------------------------

    /// Decodes the key into KEY (h / 512 mod q, NTT form) and hashes it into HASHED_KEY.
    function loadKey(bytes calldata verifyingKey) internal pure {
        if (verifyingKey.length != VERIFYING_KEY_SIZE || verifyingKey[0] != 0x09) revertWith(InvalidKey.selector);
        bool valid;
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
            // 28 bytes (16 values of 14 bits, little-endian) per word of h.
            let overflow := 0
            let source := add(verifyingKey.offset, 1)
            for { let word := 0 } lt(word, 0x400) { word := add(word, 0x20) } {
                let bits := swapBytes(calldataload(source))
                source := add(source, 28)
                let packed := 0
                for { let shift := 0 } lt(shift, 224) { shift := add(shift, 14) } {
                    let value := and(shr(shift, bits), 0x3fff)
                    overflow := or(overflow, gt(value, 12288))
                    packed := or(shl(16, packed), mulmod(value, 12265, 12289))
                }
                mstore(add(KEY, word), packed)
            }
            valid := iszero(overflow)
        }
        if (!valid) revertWith(InvalidKey.selector);
        uint256 length = verifyingKey.length;
        uint256 free = Shake256.free();
        assembly {
            calldatacopy(free, verifyingKey.offset, length)
        }
        Shake256.init();
        Shake256.absorb(free, Shake256.pad(free, length));
        Shake256.squeeze(HASHED_KEY);
    }

    /// mu = SHAKE256(hashed key || prehashed || len(ctx) || ctx || [oid] || message), at MU.
    function computeMu(bytes calldata context, uint256 kind, bytes calldata hashIdentifier, bytes calldata message)
        private
        pure
    {
        uint256 length;
        uint256 free = Shake256.free();
        assembly {
            mcopy(free, HASHED_KEY, 64)
            mstore8(add(free, 64), eq(kind, PREHASHED))
            mstore8(add(free, 65), context.length)
            length := 66
            calldatacopy(add(free, length), context.offset, context.length)
            length := add(length, context.length)
            if eq(kind, PREHASHED) {
                calldatacopy(add(free, length), hashIdentifier.offset, hashIdentifier.length)
                length := add(length, hashIdentifier.length)
            }
            calldatacopy(add(free, length), message.offset, message.length)
            length := add(length, message.length)
        }
        Shake256.init();
        Shake256.absorb(free, Shake256.pad(free, length));
        Shake256.squeeze(MU);
    }

    // ---- Signature --------------------------------------------------------------------------

    /// The signature against the key at KEY and mu at MU.
    function verifySignature(bytes calldata signature) internal pure returns (bool) {
        if (signature.length != SIGNATURE_SIZE || signature[0] != 0x39) return false;
        (bool decoded, uint256 normS2) = decodeS2(signature);
        if (!decoded) return false;
        hashToPoint(signature);
        FalconTables.write(FORWARD_TWIDDLES, INVERSE_TWIDDLES);
        nttForward();
        multiplyAcross();
        nttInverse();
        return normAccepts(normS2);
    }

    /// Decodes the compressed s2 into POLYNOMIAL (mod q) and returns its squared norm; false on any
    /// encoding the Zig decoder rejects. The body is read as one little-endian bit stream (zero
    /// past its end), 30 bytes at a time: a coefficient is a sign bit, 7 low bits, then as many
    /// zeros as its high part and a one. A high part above 6 or a magnitude above 840 fails, as
    /// does -0; after the last coefficient every remaining bit must be zero.
    function decodeS2(bytes calldata signature) internal pure returns (bool ok, uint256 norm) {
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
            // The body, then zeros, at TARGET (free until hashToPoint).
            calldatacopy(TARGET, add(signature.offset, 41), BODY_SIZE)
            mstore(add(TARGET, BODY_SIZE), 0)
            mstore(add(TARGET, add(BODY_SIZE, 0x20)), 0)
            let source := TARGET
            let bits := 0
            let available := 0
            let malformed := 0
            for { let out := POLYNOMIAL } lt(out, add(POLYNOMIAL, 0x1000)) { out := add(out, 8) } {
                if lt(available, 16) {
                    bits := or(
                        bits,
                        shl(
                            available,
                            and(
                                swapBytes(mload(source)),
                                0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
                            )
                        )
                    )
                    source := add(source, 30)
                    available := add(available, 240)
                }
                let low := and(bits, 0xff)
                let unary := and(shr(8, bits), 0x7f)
                // Zeros before the first one (0 to 6) from the lowest set bit mod 11; none: 0xff.
                let high :=
                    byte(
                        mod(and(unary, sub(0, unary)), 11),
                        0xff00010002040000030605000000000000000000000000000000000000000000
                    )
                let magnitude := or(shr(1, low), shl(7, high))
                malformed := or(malformed, or(gt(magnitude, 840), and(low, iszero(magnitude))))
                norm := add(norm, mul(magnitude, magnitude))
                mstore(out, shl(192, add(magnitude, mul(and(low, 1), sub(Q, shl(1, magnitude))))))
                high := add(high, 9)
                bits := shr(high, bits)
                available := sub(available, high)
            }
            malformed := or(malformed, bits)
            for {} lt(source, add(TARGET, BODY_SIZE)) { source := add(source, 0x20) } {
                malformed := or(malformed, mload(source))
            }
            ok := iszero(malformed)
        }
    }

    /// c = HashToPoint(nonce, mu) into TARGET, 64-bit lanes.
    function hashToPoint(bytes calldata signature) internal pure {
        assembly {
            calldatacopy(BLOCK, add(signature.offset, 1), NONCE_SIZE)
            mcopy(add(BLOCK, NONCE_SIZE), MU, 64)
        }
        Shake256.init();
        Shake256.pad(BLOCK, NONCE_SIZE + 64);
        Shake256.xorBlock(BLOCK);
        Shake256.permute();
        uint256 filled = sample(0);
        while (filled < 512) {
            Shake256.permute();
            filled = sample(filled);
        }
    }

    /// Reads the 68 16-bit words of the rate; keeps those below 61445, mod q. Writes past 512
    /// land in TARGET's slack.
    function sample(uint256 filled) private pure returns (uint256 count) {
        assembly {
            count := filled
            for { let lane := 0 } lt(lane, 0x220) { lane := add(lane, 0x20) } {
                let v := mload(lane)
                let s := and(v, 0xffff)
                mstore(add(TARGET, shl(3, count)), shl(192, mod(s, Q)))
                count := add(count, lt(s, 61445))
                s := and(shr(16, v), 0xffff)
                mstore(add(TARGET, shl(3, count)), shl(192, mod(s, Q)))
                count := add(count, lt(s, 61445))
                s := and(shr(32, v), 0xffff)
                mstore(add(TARGET, shl(3, count)), shl(192, mod(s, Q)))
                count := add(count, lt(s, 61445))
                s := and(shr(48, v), 0xffff)
                mstore(add(TARGET, shl(3, count)), shl(192, mod(s, Q)))
                count := add(count, lt(s, 61445))
            }
        }
    }

    // ---- NTT --------------------------------------------------------------------------------
    // Four coefficients per word; the butterflies at distances 256 to 4 run on whole words with a
    // per-lane Barrett reduction, floor(x * floor(2^40 / q) / 2^40), which leaves each lane below
    // 3q for x below 2^38. Lanes stay lazy (unreduced) between levels.

    /// Forward NTT levels at distances 256 to 4 (Cooley-Tukey, as mq.toNtt), two levels per pass
    /// over four words where they pair up: (256, 128), (64, 32), (16, 8), then 4.
    function nttForward() internal pure {
        assembly {
            function reduce(x) -> r {
                r := sub(
                    x,
                    mul(
                        and(
                            shr(40, mul(x, 89471204)),
                            0x0000000000ffffff0000000000ffffff0000000000ffffff0000000000ffffff
                        ),
                        12289
                    )
                )
            }
            // + 3q per lane, above any reduced lane.
            let bound := 0x0000000000009003000000000000900300000000000090030000000000009003
            for { let blocks := 1 } lt(blocks, 64) { blocks := shl(2, blocks) } {
                let half := div(0x400, blocks)
                let pointer := POLYNOMIAL
                for { let i := blocks } lt(i, shl(1, blocks)) { i := add(i, 1) } {
                    let s := shr(240, mload(add(FORWARD_TWIDDLES, shl(1, i))))
                    let pair := mload(add(FORWARD_TWIDDLES, shl(2, i)))
                    for { let end := add(pointer, half) } lt(pointer, end) { pointer := add(pointer, 0x20) } {
                        let a := mload(pointer)
                        let b := mload(add(pointer, half))
                        let x := reduce(mul(mload(add(pointer, shl(1, half))), s))
                        let c := sub(add(a, bound), x)
                        a := add(a, x)
                        x := reduce(mul(mload(add(pointer, mul(3, half))), s))
                        let d := sub(add(b, bound), x)
                        b := add(b, x)
                        x := reduce(mul(b, shr(240, pair)))
                        mstore(pointer, add(a, x))
                        mstore(add(pointer, half), sub(add(a, bound), x))
                        x := reduce(mul(d, and(shr(224, pair), 0xffff)))
                        mstore(add(pointer, shl(1, half)), add(c, x))
                        mstore(add(pointer, mul(3, half)), sub(add(c, bound), x))
                    }
                    pointer := add(pointer, mul(3, half))
                }
            }
            let pointer := POLYNOMIAL
            for { let i := 64 } lt(i, 128) { i := add(i, 1) } {
                let s := shr(240, mload(add(FORWARD_TWIDDLES, shl(1, i))))
                let a := mload(pointer)
                let x := reduce(mul(mload(add(pointer, 0x20)), s))
                mstore(pointer, add(a, x))
                mstore(add(pointer, 0x20), sub(add(a, bound), x))
                pointer := add(pointer, 0x40)
            }
        }
    }

    /// Per word: forward levels at distances 2 and 1, the product by h / 512, inverse levels at
    /// distances 1 and 2.
    function multiplyAcross() internal pure {
        assembly {
            for { let w := 0 } lt(w, 128) { w := add(w, 1) } {
                let word := mload(add(POLYNOMIAL, shl(5, w)))
                let a0 := shr(192, word)
                let a1 := and(shr(128, word), 0xffffffffffffffff)
                let a2 := and(shr(64, word), 0xffffffffffffffff)
                let a3 := and(word, 0xffffffffffffffff)
                let s := shr(240, mload(add(FORWARD_TWIDDLES, shl(1, add(128, w)))))
                let x := mulmod(a2, s, Q)
                a2 := add(a0, sub(Q, x))
                a0 := add(a0, x)
                x := mulmod(a3, s, Q)
                a3 := add(a1, sub(Q, x))
                a1 := add(a1, x)
                let pair := mload(add(FORWARD_TWIDDLES, shl(2, add(128, w))))
                x := mulmod(a1, shr(240, pair), Q)
                a1 := add(a0, sub(Q, x))
                a0 := add(a0, x)
                x := mulmod(a3, and(shr(224, pair), 0xffff), Q)
                a3 := add(a2, sub(Q, x))
                a2 := add(a2, x)
                let h := mload(add(KEY, shl(3, w)))
                a0 := mulmod(a0, shr(240, h), Q)
                a1 := mulmod(a1, and(shr(224, h), 0xffff), Q)
                a2 := mulmod(a2, and(shr(208, h), 0xffff), Q)
                a3 := mulmod(a3, and(shr(192, h), 0xffff), Q)
                pair := mload(add(INVERSE_TWIDDLES, shl(2, add(128, w))))
                x := add(a0, a1)
                a1 := mulmod(add(a0, sub(Q, a1)), shr(240, pair), Q)
                a0 := x
                x := add(a2, a3)
                a3 := mulmod(add(a2, sub(Q, a3)), and(shr(224, pair), 0xffff), Q)
                a2 := x
                s := shr(240, mload(add(INVERSE_TWIDDLES, shl(1, add(128, w)))))
                x := add(a0, a2)
                a2 := mulmod(add(a0, sub(24578, a2)), s, Q)
                a0 := x
                x := add(a1, a3)
                a3 := mulmod(add(a1, sub(Q, a3)), s, Q)
                a1 := x
                mstore(add(POLYNOMIAL, shl(5, w)), or(or(shl(192, a0), shl(128, a1)), or(shl(64, a2), a3)))
            }
        }
    }

    /// Inverse NTT levels at distances 4 to 256 (Gentleman-Sande, as mq.fromNtt without the
    /// halving; the 1/512 is in the key): 4, then (8, 16), (32, 64), (128, 256) over four words.
    /// Inputs at distance 4 are below 4q; each level doubles the bound, which it adds before
    /// subtracting.
    function nttInverse() internal pure {
        assembly {
            function reduce(x) -> r {
                r := sub(
                    x,
                    mul(
                        and(
                            shr(40, mul(x, 89471204)),
                            0x0000000000ffffff0000000000ffffff0000000000ffffff0000000000ffffff
                        ),
                        12289
                    )
                )
            }
            let bound := mul(0x0000000000000001000000000000000100000000000000010000000000000001, mul(4, Q))
            let pointer := POLYNOMIAL
            for { let i := 64 } lt(i, 128) { i := add(i, 1) } {
                let s := shr(240, mload(add(INVERSE_TWIDDLES, shl(1, i))))
                let a := mload(pointer)
                let b := mload(add(pointer, 0x20))
                mstore(pointer, add(a, b))
                mstore(add(pointer, 0x20), reduce(mul(sub(add(a, bound), b), s)))
                pointer := add(pointer, 0x40)
            }
            bound := shl(1, bound)
            for { let blocks := 16 } blocks { blocks := shr(2, blocks) } {
                let quarter := div(0x400, blocks)
                pointer := POLYNOMIAL
                for { let i := blocks } lt(i, shl(1, blocks)) { i := add(i, 1) } {
                    let pair := mload(add(INVERSE_TWIDDLES, shl(2, i)))
                    let s := shr(240, mload(add(INVERSE_TWIDDLES, shl(1, i))))
                    for { let end := add(pointer, quarter) } lt(pointer, end) { pointer := add(pointer, 0x20) } {
                        let a := mload(pointer)
                        let b := mload(add(pointer, quarter))
                        let c := mload(add(pointer, shl(1, quarter)))
                        let d := mload(add(pointer, mul(3, quarter)))
                        let x := add(a, b)
                        b := reduce(mul(sub(add(a, bound), b), shr(240, pair)))
                        a := x
                        x := add(c, d)
                        d := reduce(mul(sub(add(c, bound), d), and(shr(224, pair), 0xffff)))
                        c := x
                        mstore(pointer, add(a, c))
                        mstore(add(pointer, shl(1, quarter)), reduce(mul(sub(add(a, shl(1, bound)), c), s)))
                        mstore(add(pointer, quarter), add(b, d))
                        mstore(add(pointer, mul(3, quarter)), reduce(mul(sub(add(b, shl(1, bound)), d), s)))
                    }
                    pointer := add(pointer, mul(3, quarter))
                }
                bound := shl(2, bound)
            }
        }
    }

    /// s1 = c - s2 h: every centred coefficient within 840, s2 nonzero, and
    /// |s1|^2 + |s2|^2 <= 34034726 (mq.squaredNormBounded and verifyMu). Four lanes at a time:
    /// reduced (Barrett, then two conditional subtractions of q), folded to |s1| (q - r above
    /// (q - 1) / 2), checked against 840 through bit 32, and squared and summed at once as the top
    /// lane of the product with the lane-reversed word.
    function normAccepts(uint256 normS2) internal pure returns (bool accepted) {
        assembly {
            function lanesAtLeast(r, complement) -> m {
                m := and(
                    shr(32, add(r, complement)),
                    0x0000000000000001000000000000000100000000000000010000000000000001
                )
            }
            let sum := 0
            let large := 0
            for { let w := 0 } lt(w, 0x1000) { w := add(w, 0x20) } {
                // + 512 q per lane: above every lane of the inverse NTT's output.
                let r :=
                    sub(
                        add(mload(add(TARGET, w)), 0x0000000000600200000000000060020000000000006002000000000000600200),
                        mload(add(POLYNOMIAL, w))
                    )
                r := sub(
                    r,
                    mul(
                        and(
                            shr(40, mul(r, 89471204)),
                            0x0000000000ffffff0000000000ffffff0000000000ffffff0000000000ffffff
                        ),
                        Q
                    )
                )
                r := sub(r, mul(lanesAtLeast(r, 0x00000000ffffcfff00000000ffffcfff00000000ffffcfff00000000ffffcfff), Q))
                r := sub(r, mul(lanesAtLeast(r, 0x00000000ffffcfff00000000ffffcfff00000000ffffcfff00000000ffffcfff), Q))
                let upper :=
                    mul(
                        lanesAtLeast(r, 0x00000000ffffe7ff00000000ffffe7ff00000000ffffe7ff00000000ffffe7ff),
                        0xffffffffffffffff
                    )
                r := or(
                    and(r, not(upper)),
                    and(sub(0x0000000000003001000000000000300100000000000030010000000000003001, r), upper)
                )
                large := or(large, add(r, 0x00000000fffffcb700000000fffffcb700000000fffffcb700000000fffffcb7))
                let reversed :=
                    or(
                        or(shl(192, r), shr(192, r)),
                        or(
                            and(shl(64, r), 0xffffffffffffffff00000000000000000000000000000000),
                            and(shr(64, r), 0xffffffffffffffff0000000000000000)
                        )
                    )
                sum := add(sum, shr(192, mul(r, reversed)))
            }
            large := and(large, 0x0000000100000000000000010000000000000001000000000000000100000000)
            accepted := and(iszero(large), and(gt(normS2, 0), iszero(gt(add(sum, normS2), 34034726))))
        }
    }
}
