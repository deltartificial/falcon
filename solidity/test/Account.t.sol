// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FNDSAVerifier} from "../src/FNDSAVerifier.sol";
import {FNDSAVerifier512} from "../src/FNDSAVerifier512.sol";
import {FNDSAVerifier1024} from "../src/FNDSAVerifier1024.sol";
import {FNDSAAccount} from "../examples/FNDSAAccount.sol";
import {Cases} from "./utils/Cases.sol";

/// The ERC-1271 account of examples/ on signatures of the Zig signer (test/oracle).
contract AccountTest is Cases {
    bytes4 internal constant MAGIC_VALUE = 0x1626ba7e;
    bytes4 internal constant INVALID = 0xffffffff;

    function testAccount512() public {
        check(9, new FNDSAVerifier512());
    }

    function testAccount1024() public {
        check(10, new FNDSAVerifier1024());
    }

    function check(uint256 logn, FNDSAVerifier verifier) internal {
        bytes32 hash = keccak256("transfer 1 ether");
        bytes32 seed = keccak256(abi.encode("account", logn));
        (bytes memory key, bytes memory bare) = oracleSign(logn, seed, "", hex"00", abi.encodePacked(hash));
        FNDSAAccount account = new FNDSAAccount(verifier, key);
        FNDSAAccount other = new FNDSAAccount(verifier, key);
        assertEq(account.domain(), abi.encodePacked(block.chainid, address(account)), "domain");
        (, bytes memory signature) = oracleSign(logn, seed, account.domain(), hex"00", abi.encodePacked(hash));
        assertTrue(account.isValidSignature(hash, signature) == MAGIC_VALUE, "valid");
        assertTrue(account.isValidSignature(keccak256("transfer 2 ether"), signature) == INVALID, "other hash");
        assertTrue(account.isValidSignature(hash, flip(signature, 8 * 100)) == INVALID, "altered signature");
        assertTrue(account.isValidSignature(hash, "") == INVALID, "empty signature");
        assertTrue(other.isValidSignature(hash, signature) == INVALID, "other account, same key");
        assertTrue(account.isValidSignature(hash, bare) == INVALID, "empty context");
        vm.chainId(block.chainid + 1);
        assertTrue(account.isValidSignature(hash, signature) == INVALID, "other chain");
        assertTrue(verifier.verify(key, hash, bare) == 0x024ad318, "ERC-7913, encoded key");
    }
}
