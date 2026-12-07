// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

/// The Foundry cheatcodes the tests and scripts use.
interface Vm {
    function ffi(string[] calldata command) external returns (bytes memory result);
    function readFile(string calldata path) external view returns (string memory data);
    function parseBytes(string calldata text) external pure returns (bytes memory parsed);
    function toString(uint256 value) external pure returns (string memory text);
    function toString(bytes32 value) external pure returns (string memory text);
    function toString(bytes calldata value) external pure returns (string memory text);
    function split(string calldata input, string calldata delimiter) external pure returns (string[] memory outputs);
    function parseUint(string calldata text) external pure returns (uint256 parsed);
    function assume(bool condition) external pure;
    function chainId(uint256 newChainId) external;
    function snapshotValue(string calldata group, string calldata name, uint256 value) external;
    function snapshotGasLastCall(string calldata group, string calldata name) external returns (uint256 gasUsed);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// Base for the tests: cheatcodes, assertions and console output without forge-std.
abstract contract TestBase {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant CONSOLE = 0x000000000000000000636F6e736F6c652e6c6f67;

    function log(string memory text, uint256 value) internal view {
        (bool ok,) = CONSOLE.staticcall(abi.encodeWithSignature("log(string,uint256)", text, value));
        ok;
    }

    function assertTrue(bool condition, string memory message) internal pure {
        require(condition, message);
    }

    function assertFalse(bool condition, string memory message) internal pure {
        require(!condition, message);
    }

    function assertEq(bytes memory actual, bytes memory expected, string memory message) internal pure {
        require(keccak256(actual) == keccak256(expected), message);
    }

    function assertEq(uint256 actual, uint256 expected, string memory message) internal pure {
        require(actual == expected, message);
    }

    function flip(bytes memory data, uint256 bit) internal pure returns (bytes memory copy) {
        copy = bytes.concat(data);
        copy[bit / 8] ^= bytes1(uint8(1) << uint8(bit % 8));
    }
}
