// SPDX-License-Identifier: UNLICENSED
pragma solidity ^0.8.24;

import {Shake256} from "../src/Shake256.sol";
import {TestBase} from "./utils/Vm.sol";

/// SHAKE256 against hashlib.shake_256 on the bytes (7 i + 3) mod 256: empty input (the FIPS 202
/// example), one byte, the rate boundaries 135, 136, 137, 271 and 272, a verifying key's 897, and
/// outputs of one, two and nine blocks; inputs in the low memory `enter` saves, across FRAME.
contract Shake256Test is TestBase {
    function input(uint256 length) internal pure returns (bytes memory data) {
        data = new bytes(length);
        for (uint256 i = 0; i < length; i++) {
            data[i] = bytes1(uint8((i * 7 + 3) & 0xff));
        }
    }

    function check(uint256 length, uint256 outputLength, bytes memory expected) internal pure {
        bytes memory data = input(length);
        bytes memory before = abi.encode(data);
        bytes memory output = Shake256.digest(data, outputLength);
        assertEq(output, expected, "shake256 output");
        assertEq(abi.encode(data), before, "input preserved");
    }

    function testKnownAnswers() public pure {
        check(0, 32, hex"46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
        check(
            1,
            64,
            hex"db4252337900d8ab7f609d170135d459a6798945d5a574d4a9db7b623c754d078fb2239762994969a1f372801817bb304f5b549a6bb5cb7c69950c5f439caf19"
        );
        check(
            135,
            136,
            hex"0213fc98352f009fafdf8ee1ea36391485a85aa6f6c07a5cd81266d21eb17f9af3e3a6aa4a5e03793be3a4da4ba01c438b689164fc6bebb290eb372bfecd569d2a69dc220bc2dae5d6cf9d3995091e4059d9e84618faa6b7de2d5e6f5d35313e6843196ea42cf421268e4d129cfec24bd4d421b1b40473134ade8603b8bc69db9d10b25e24c9de8a"
        );
        check(
            136,
            137,
            hex"c00f43811e5b4a38e14e3c06d8a5ce34115a19cd604ce5bac6c3823b76046d5c6b149f173bef3089dbfe66774f9723bc344ecbaa7e9674df4ceb8558811423c5913b6167176f8c2e18378ec5f62a4342aff67ea93d488ca27140a678ce2163ff449e2fad54a00e0e2ab9c0d8a15379cdde8c9de63b699ea9bb935d384f92a76e28b18d0b7dfea5e871"
        );
        check(
            137,
            300,
            hex"3c983983487bcbe74feba53b35bb1e05812379cb4116d9761f78d2ce3177866edc88e750bfaf43bd31ccd052078d97406fbfca21145c09c8d9bd1e81cd443e31aa69827bf0f1d9fddf4b028252de8dbfae953870c3b10347251986b7b49b2406d3e625526d331a8ac1b4d02976893c1fd0837dbc3327f2ecb90ddf5b4990faba3d1c6fa76502b431aa5c71daf885783a279b9a1c88a753f15d06de7fd52e5c5412daa844cba2d130e036120781dd3a09860fbc326626bf99234241536491813d8ee261efbdb8773f71052c59746b7f4a90971f6344469646ce08f6e8062f6fa0f32a489f6c107e5c4d0284bf9c45ace98c18e91a1adf5fa315c6714141bc06e5391350e34d517390131f4b73d42971dcecd9ad9d91ce8343d584cb5d467ba4894951308166705b20dc1adb48"
        );
        check(
            271,
            64,
            hex"bcb97927f18cf6a655d69f2eae4345f8899213b35283d8fc5bca40dca12fdc1cc00f04a8fd4d28b0945e3351b3be2acd1253a60cb82178b40879f431bb9a6481"
        );
        check(
            272,
            1100,
            hex"fbb7df100461f5db3224c3b715603b5a52f92bd0f761d9361d4aa0613d47033bc8d8f05b01b30fe0cb993f1d67031226e657bcd1ac47b91c40cbbe31818a1f0dcf1e0b5ee66facb706eb1fe3082b5ee864b0d7df7e769809c168e2665bbf2947df9e811d25b0d8ec1597882555179868825fc58a96b42974cb8320969c7e079533757fa3856dc412ed121e83382387fa34ce838ec0399511ed589f85f05c7387b0c4a3592a53c80a959742640608f58714f194dd80ab8be22217e1c6db2a70ef8cedd0884921a238f47e028cf055023bac6abdf60b400f6e01a2a17e53e3698e826cf13263b065b40c7766ca6527491914a4cca80b8e44c7e0572156b010203498ecdbacb6fa725b3ad2203ff0ae4c55e0cd660b15d7b5a19d2436637e8c3d1d5c205ed05cd5b4adf65f8ffa26adcc78ecae47a66751059b2169b33a63144ee41e2b349e967e7488b2b1fc30604339ce76c4975e6c2098403b50132aef7199d4c32a68e1697407d50fa0e7f62d2175814ccec858ccb257559b5ba4bfd6f319831e814dbe4a792b112dabbc99ecaa9eeb823d1e1e0c9cba68be820dd352431f17be2c5e426f75066d7c47b45251a76c246b844316efcdad7c351d4e62d8521f152ce0bc247e8b685b249ee360129c2aa4f2d1f0efc44b34715c70fc4f7cb433ab457297d5f0254167d8e6d2eb9c18c439837c8ab0d2dc43750e2fe1081aaf4f982271f3f42002b94198d94f314563e84871a72fb532cef0d0fa1414a54e8cf2b795b4eb1088fb785177de1a486f50432ab44b3c9c9aba276073c232652baaed7632761613f2b5862ba3003139ae415ba422e7deb4ec7da13b83765981cf0c274ef2c0f58d48fc1191afd843de01eb3b11c43406b16bc18dd06e6e6741e357a39e3bfe8d45999ac493e15401ac3deb8dbab27becdcec46012fdc55a3d690913aaf499f2126b34d7559a11fafd760beddcd74a28ee83637280bd7c8cf8d1d54f415094ab9bdd99dacbf37a05719a8b50e97bdcadee85855506b210687d5e45cc7afd18f19f05920a31c82a25f061a1731cf154011cf9b2343ce9b64a707bdb11dee017403685780c6bdaf03a601cd0e5c31bf7845364600b0feece6ae957295afb2fa7256674a52adcbae851f9458f932bb5206605d3b1a1c6212032776034b121889ce47e5e40ab638b5e881cf6e41c69b43f7b6a63906d00e78e6a63d059b0f15889b546320fd3d525e8c0ba546508d729fcfb61c5bff08bfa2ef7fde95c62d35214d7e8d6b1fb1826023200c5f6c769f94e2aa3f54775dd0c13dc8765956781fb143a18ddfd2f9c2351ac302ef8340f83807b6e675155f30b54289e4311f3cf0b219eed53b747675772270d968e67efb7baa8b5ec18ce259dceb00f8bf9a0d7977a3bf8d4dee3f26e62867b55f77b1321ff0c9d6a72320bb8cb2c5a978e95d43d14103319291e6572b01d0bb564ff563ee38cd58d0421eb5f8391288de48a07c53f11f30a37f6d91eae059f808d5e59486d353ef135c05db67dbe82f94a90f82ab901b0cecb5382a830891d6"
        );
        check(
            897,
            64,
            hex"2e7528cc596f78e4a58d48bf1d173c6ee00dc140f1727d97177b7f6acad96646e52ef1263307474f451cdae375db692646cffd10122715e7c6cae466d70cd367"
        );
    }

    /// From fresh memory the 2240 bytes end at WORKSPACE_END, their last word at FRAME.
    function testInputUpToWorkspaceEnd() public pure {
        check(
            2240,
            64,
            hex"6a25f9d78c848797492b76c7a3ebdb6beee09437978864769acf4452815ecd0b371f817e342d7a7db44f4e820e8778e8ca71418a49bba511f10e2af59b7bce76"
        );
    }

    /// 300 bytes allocated at addresses below, across, at and above FRAME (the length word at
    /// FRAME for 0x940).
    function testInputAcrossFrame() public pure {
        uint256[7] memory addresses = [uint256(0x180), 0x8a0, 0x900, 0x920, 0x940, 0x960, 0x1000];
        for (uint256 i = 0; i < addresses.length; i++) {
            uint256 at = addresses[i];
            assembly {
                mstore(0x40, at)
            }
            check(
                300,
                64,
                hex"685d9873233fd4c7ce4bb15d7b947c9841f0e5cc18847a4ef07769ccb13022be75ab878b1c49a037276714755b87c8e553c98b24721f93b444598fb0d5826391"
            );
        }
    }

    function testPermutationGas() public view {
        Shake256.enter(Shake256.WORKSPACE_END);
        Shake256.init();
        uint256 start = gasleft();
        Shake256.permute();
        uint256 used = start - gasleft();
        Shake256.leave();
        log("keccak-f[1600] gas", used);
    }
}
