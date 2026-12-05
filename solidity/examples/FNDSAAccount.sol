// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {IERC1271} from "../src/interfaces/IERC1271.sol";
import {IERC7913SignatureVerifier} from "../src/interfaces/IERC7913SignatureVerifier.sol";
import {FNDSAVerifier} from "../src/FNDSAVerifier.sol";

/// Example: an account whose owner is an FN-DSA key. ERC-1271 `isValidSignature` asks the verifier
/// (ERC-7913) whether `signature` signs `hash` (as a raw 32-byte message, empty context) under the
/// key, registered once at construction so that each check reads its decoded form.
contract FNDSAAccount is IERC1271 {
    bytes4 private constant MAGIC_VALUE = IERC1271.isValidSignature.selector;
    bytes4 private constant INVALID = 0xffffffff;

    FNDSAVerifier public immutable verifier;
    bytes32 public immutable keyId;

    constructor(FNDSAVerifier verifier_, bytes memory publicKey) {
        verifier = verifier_;
        keyId = verifier_.register(publicKey);
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        bytes4 result = verifier.verify(abi.encodePacked(keyId), hash, signature);
        return result == IERC7913SignatureVerifier.verify.selector ? MAGIC_VALUE : INVALID;
    }
}
