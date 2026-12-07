// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {IERC1271} from "../src/interfaces/IERC1271.sol";
import {FNDSAVerifier} from "../src/FNDSAVerifier.sol";

/// Example: an account whose owner is an FN-DSA key. ERC-1271 `isValidSignature` asks the verifier
/// whether `signature` signs `hash` (as a raw 32-byte message) under the key, registered once at
/// construction so that each check reads its decoded form. The FN-DSA context is `domain()`, the
/// chain id and this account's address: a signature for one account does not replay on another
/// account of the same key, or on another chain, whatever `hash` commits to.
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
        return verifier.verify(keyId, abi.encodePacked(hash), domain(), signature) ? MAGIC_VALUE : INVALID;
    }

    /// The FN-DSA context the owner signs under: block.chainid, then address(this) (52 bytes).
    function domain() public view returns (bytes memory) {
        return abi.encodePacked(block.chainid, address(this));
    }
}
