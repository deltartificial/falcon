// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Harness512, Harness1024, IHarness} from "./Harness.sol";
import {TestBase} from "./utils/Vm.sol";

/// The conformance vectors of the Lean model (../vectors/formal, see vectors/README.md): every
/// case of the degree-512 and degree-1024 files through the library entry points (`verify` for a
/// raw message, `verifyPrehashed`, `verifyMu`), against the `evm` column: the model's verdict
/// with the departures of these verifiers (formal/Falcon/Departures.lean, `evmVerifyBytes`).
contract FormalVectorsTest is TestBase {
    function testFormalVectors512() public {
        checkFile(new Harness512(), "../vectors/formal/logn9.txt");
    }

    function testFormalVectors1024() public {
        checkFile(new Harness1024(), "../vectors/formal/logn10.txt");
    }

    function checkFile(IHarness harness, string memory path) internal view {
        string[] memory lines = vm.split(vm.readFile(path), "\n");
        uint256 accepted = 0;
        uint256 checked = 0;
        for (uint256 i = 0; i < lines.length; i++) {
            string[] memory fields = vm.split(lines[i], " ");
            if (fields.length != 10) continue;
            bool expected = keccak256(bytes(fields[3])) == keccak256("accept");
            uint8 code = uint8(vm.parseBytes(fields[5])[0]);
            bytes memory key = field(fields[6]);
            bytes memory signature = field(fields[7]);
            bytes memory context = field(fields[8]);
            bytes memory message = field(fields[9]);
            bool verdict;
            if (code == 0x00) verdict = harness.verify(key, message, context, signature);
            else if (code == 0xfe) verdict = harness.verifyMu(key, message, signature);
            else verdict = harness.verifyPrehashed(key, code, message, context, signature);
            require(verdict == expected, string.concat(path, ": ", fields[0]));
            if (expected) accepted++;
            checked++;
        }
        assertTrue(accepted > 0 && accepted < checked, "accepted and rejected cases");
    }

    function field(string memory text) internal pure returns (bytes memory) {
        return keccak256(bytes(text)) == keccak256("-") ? bytes("") : vm.parseBytes(text);
    }
}
