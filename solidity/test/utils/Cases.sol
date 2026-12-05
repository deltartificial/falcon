// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {TestBase} from "./Vm.sol";

/// Known answers from test/fixtures (script/fixtures.py, from vectors/) and cases from the Zig
/// oracle (test/oracle, through ffi).
abstract contract Cases is TestBase {
    uint256 internal constant REJECTED = 0;
    uint256 internal constant ACCEPTED = 1;
    uint256 internal constant INVALID_KEY = 2;
    uint256 internal constant CONTEXT_TOO_LONG = 3;
    uint256 internal constant INVALID_EXTERNAL_MU = 4;

    uint8 internal constant RAW = 0x00;
    uint8 internal constant EXTERNAL_MU = 0xfe;
    /// Not a pre-hash identifier.
    uint8 internal constant UNKNOWN = 0x07;

    struct Vector {
        bytes key;
        bytes signature;
        bytes context;
        uint8 hashId;
        bytes message;
    }

    struct Case {
        bytes key;
        bytes signature;
        bytes context;
        bytes oid;
        bytes message;
        bytes preimage;
        uint256 verdict;
        bool prehashed;
    }

    /// The 20 signatures of test/fixtures/fndsa{512,1024}.txt: known answer then extra, per index.
    function vectors(uint256 logn) internal view returns (Vector[] memory list) {
        string memory path = string.concat("test/fixtures/fndsa", vm.toString(uint256(1) << logn), ".txt");
        string[] memory lines = vm.split(vm.readFile(path), "\n");
        list = new Vector[](20);
        uint256 count = 0;
        for (uint256 i = 0; i < lines.length; i++) {
            string[] memory fields = vm.split(lines[i], " ");
            if (fields.length != 6) continue;
            list[count] = Vector({
                key: vm.parseBytes(fields[1]),
                signature: vm.parseBytes(fields[2]),
                context: parseOrEmpty(fields[3]),
                hashId: uint8(vm.parseUint(string.concat("0x", fields[4]))),
                message: parseOrEmpty(fields[5])
            });
            count++;
        }
        assertEq(count, 20, "20 fixtures");
    }

    function parseOrEmpty(string memory field) private pure returns (bytes memory) {
        if (keccak256(bytes(field)) == keccak256("-")) return "";
        return vm.parseBytes(field);
    }

    function oracle(uint256 logn, bytes32 seed) internal returns (Case memory c) {
        string[] memory command = new string[](4);
        command[0] = "test/oracle/zig-out/oracle";
        command[1] = "fuzz";
        command[2] = vm.toString(logn);
        command[3] = vm.toString(seed);
        // The fields of Case, in order: decoded as the struct behind its offset.
        c = abi.decode(bytes.concat(bytes32(uint256(32)), vm.ffi(command)), (Case));
    }

    /// The Zig verdict on any input.
    function oracleCheck(
        uint256 logn,
        bytes memory key,
        bytes memory signature,
        bytes memory context,
        bytes memory oid,
        bytes memory message
    ) internal returns (uint256) {
        string[] memory command = new string[](8);
        command[0] = "test/oracle/zig-out/oracle";
        command[1] = "check";
        command[2] = vm.toString(logn);
        command[3] = vm.toString(key);
        command[4] = vm.toString(signature);
        command[5] = vm.toString(context);
        command[6] = vm.toString(oid);
        command[7] = vm.toString(message);
        return abi.decode(vm.ffi(command), (uint256));
    }

    /// A key from `seed` and its signature of `message` (raw, or under `oid`).
    function oracleSign(uint256 logn, bytes32 seed, bytes memory context, bytes memory oid, bytes memory message)
        internal
        returns (bytes memory key, bytes memory signature)
    {
        string[] memory command = new string[](7);
        command[0] = "test/oracle/zig-out/oracle";
        command[1] = "sign";
        command[2] = vm.toString(logn);
        command[3] = vm.toString(seed);
        command[4] = vm.toString(context);
        command[5] = vm.toString(oid);
        command[6] = vm.toString(message);
        (key, signature) = abi.decode(vm.ffi(command), (bytes, bytes));
    }

    /// The DER OID of a pre-hash identifier (2.16.840.1.101.3.4.2.hashId).
    function oidOf(uint8 hashId) internal pure returns (bytes memory) {
        if (hashId == RAW || hashId == EXTERNAL_MU) return abi.encodePacked(hashId);
        return abi.encodePacked(hex"06096086480165030402", hashId);
    }

    /// The hash identifier an OID names: RAW, EXTERNAL_MU, a pre-hash, or UNKNOWN.
    function hashIdOf(bytes memory oid) internal pure returns (uint8) {
        if (oid.length == 1 && (oid[0] == 0x00 || oid[0] == 0xfe)) return uint8(oid[0]);
        if (oid.length != 11 || keccak256(oidOf(uint8(oid[10]))) != keccak256(oid)) return UNKNOWN;
        uint8 id = uint8(oid[10]);
        return digestSize(id) == 0 ? UNKNOWN : id;
    }

    /// Digest length of a pre-hash (FNDSACore.prehashOid), 0 for none.
    function digestSize(uint8 hashId) internal pure returns (uint256) {
        if (hashId == 0x01 || hashId == 0x06 || hashId == 0x08 || hashId == 0x0b) return 32;
        if (hashId == 0x02 || hashId == 0x09) return 48;
        if (hashId == 0x03 || hashId == 0x0a || hashId == 0x0c) return 64;
        return 0;
    }
}
