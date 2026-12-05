// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {FalconKeyRegistry} from "../src/FalconKeyRegistry.sol";
import {Harness, PhaseHarness} from "./Harness.sol";
import {Shake256} from "../src/Shake256.sol";
import {TestBase} from "./utils/Vm.sol";

/// Verification gas on the first degree-512 vector of vectors/verify.txt (raw, "message",
/// context "domain"), measured around the external call (calldata copying included, the 21000
/// of a transaction and its calldata cost not). `forge test --match-contract Gas -vv` prints it.
contract GasTest is TestBase {
    function vector() internal view returns (bytes memory key, bytes memory signature) {
        string[] memory lines = vm.split(vm.readFile("../vectors/verify.txt"), "\n");
        for (uint256 i = 0; i < lines.length; i++) {
            string[] memory fields = vm.split(lines[i], " ");
            if (fields.length == 4 && vm.parseUint(fields[0]) == 9 && vm.parseUint(fields[1]) == 0) {
                return (vm.parseBytes(fields[2]), vm.parseBytes(fields[3]));
            }
        }
        revert("no vector");
    }

    function testGas() public {
        (bytes memory key, bytes memory signature) = vector();
        Harness harness = new Harness();
        FalconKeyRegistry registry = new FalconKeyRegistry();
        PhaseHarness phases = new PhaseHarness();

        uint256 start = gasleft();
        bool accepted = harness.verify(key, signature, "domain", "message");
        log("verify, encoded key", start - gasleft());
        assertTrue(accepted, "accepted");

        start = gasleft();
        bytes32 id = registry.register(key);
        log("register (once per key)", start - gasleft());
        start = gasleft();
        accepted = registry.verify(id, signature, "domain", "message");
        log("verify, registered key", start - gasleft());
        assertTrue(accepted, "registry accepted");

        bytes memory mu = muOf(key);
        start = gasleft();
        accepted = harness.verifyMu(key, signature, mu);
        log("verify, encoded key, external mu", start - gasleft());
        assertTrue(accepted, "external mu accepted");
        start = gasleft();
        accepted = registry.verifyMu(id, signature, mu);
        log("verify, registered key, external mu", start - gasleft());
        assertTrue(accepted, "registry external mu accepted");

        (uint256[8] memory gas, bool phasesAccepted) = phases.phases(key, signature, "domain", "message");
        assertTrue(phasesAccepted, "phases accepted");
        log("phase: decode and hash key", gas[0]);
        log("phase: mu", gas[1]);
        log("phase: decode s2", gas[2]);
        log("phase: hash to point", gas[3]);
        log("phase: forward NTT (distances 256..4)", gas[4]);
        log("phase: NTT distances 2, 1, product, inverse 1, 2", gas[5]);
        log("phase: inverse NTT (distances 4..256)", gas[6]);
        log("phase: norm", gas[7]);
    }

    /// mu for "message" under "domain", raw: SHAKE256(SHAKE256(key) || 0 || 6 || "domain" || "message").
    function muOf(bytes memory key) internal pure returns (bytes memory) {
        return Shake256.digest(abi.encodePacked(Shake256.digest(key, 64), hex"0006", "domain", "message"), 64);
    }
}
