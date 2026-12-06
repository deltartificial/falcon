# Solidity verifiers

FN-DSA (FIPS 206, Falcon) verification on the EVM, for FN-DSA-512 and FN-DSA-1024, with the accept
and reject decisions of `src/verify.zig`. Solidity 0.8.24 or later, EVM Cancun (`mcopy`).

## Install

Foundry, as a git submodule:

```sh
forge install deltartificial/zig-fn-dsa
echo 'falcon/=lib/zig-fn-dsa/solidity/src/' >> remappings.txt
```

Soldeer, as a git dependency (pin a commit):

```sh
forge soldeer install falcon~0.0.1 --git https://github.com/deltartificial/zig-fn-dsa.git --rev <commit>
echo 'falcon/=dependencies/falcon-0.0.1/solidity/src/' >> remappings.txt
```

```solidity
import {FNDSA512} from "falcon/FNDSA512.sol";

contract Vault {
    bytes32 public ownerKeyHash; // keccak256 of the owner's 897-byte public key

    function withdraw(bytes calldata publicKey, bytes calldata message, bytes calldata signature) external {
        require(keccak256(publicKey) == ownerKeyHash, "not the owner");
        require(FNDSA512.verify(publicKey, message, "vault v1", signature), "bad signature");
        // ...
    }
}
```

Compiler settings: the unrolled Keccak makes solc's default optimizer passes very slow (the full
Yul sequence had not finished after 20 minutes, the legacy defaults after 3, each past 24 GB). Use
the settings of `foundry.toml`, which build in seconds:

```toml
[profile.default]
evm_version = "cancun"
via_ir = true
optimizer = true

[profile.default.optimizer_details]
yul = true

[profile.default.optimizer_details.yulDetails]
optimizerSteps = ":fDnTOcmu"
```

Or deploy `FNDSAVerifier512` / `FNDSAVerifier1024` once and call them (ERC-7913 included); see
`examples/FNDSAAccount.sol` for an ERC-1271 account on top of a verifier. The ERC-7913 entry point
verifies `hash` under an empty context, so a signature is bound only to what `hash` commits to:
the example account signs under the context `abi.encodePacked(block.chainid, address(this))`
instead, so that one signature does not replay on another account of the same key or on another
chain.

## API

`FNDSA512` and `FNDSA1024` (libraries, internal functions; `FNDSACore` is shared) and the
contracts `FNDSAVerifier512` and `FNDSAVerifier1024` have the same functions. Arguments are
calldata at any offset, read in place (the signature is never copied whole).

| Function | Verifies |
| --- | --- |
| `verify(publicKey, message, context, signature)` | raw message, context of at most 255 bytes |
| `verifyMemory(publicKey, message, context, signature)` | the same, message in memory (library) |
| `verifyPrehashed(publicKey, hashId, digest, context, signature)` | HashFN-DSA: `digest` under `hashId` |
| `verifyPrehashSha256(publicKey, message, context, signature)` | HashFN-DSA, SHA-256 computed on chain (precompile 0x02) |
| `verifyMu(publicKey, mu, signature)` | an external 64-byte mu |
| `decodeKey(publicKey)` | (library) the key data: h / n in NTT form and SHAKE256(publicKey) |
| `verify(bytes key, bytes32 hash, bytes signature)` | (contracts) ERC-7913: `hash` as the message, empty context; returns the selector or `0xffffffff` |
| `register(publicKey)` | (contracts) stores the key data once, returns `keccak256(publicKey)` |

The libraries have `address keyData` overloads of every function, the contracts `bytes32 keyId`
overloads (and the ERC-7913 `key` may be a 32-byte id): a key registered once is read with one
`EXTCODECOPY` (SSTORE2 style) instead of being decoded and hashed again. `hashId` is the last
byte of the NIST hash OID 2.16.840.1.101.3.4.2.x: `0x01` SHA-256, `0x02` SHA-384, `0x03`
SHA-512, `0x06` SHA-512/256, `0x08` SHA3-256, `0x09` SHA3-384, `0x0a` SHA3-512, `0x0b` SHAKE128
(32 bytes), `0x0c` SHAKE256 (64 bytes); the constants are in `FNDSACore`.

**Never reverts.** Every `verify*` function returns false (ERC-7913: `0xffffffff`) on any input
the Zig verifier rejects or refuses: a key or signature of another length, degree or header, a key
value not below q, a non-canonical s2, a context over 255 bytes, an unknown hash identifier, an
unregistered key id. Only `register` reverts (`InvalidKey`). Out of gas aside, a call returns.

Departures from the Zig library:

- Errors are false: no error codes.
- `verifyPrehashed` rejects a digest whose length is not its hash's; the Zig verifier signs and
  verifies any length.
- `verifyMu` takes no context (the Zig verifier still checks its length for an external mu).
- Only degrees 512 and 1024 (logn 9 and 10); the Zig library also has the reduced degrees 4 to 256.

These are stated in Lean as `evmVerifyBytes` (`../formal/Falcon/Departures.lean`), whose verdicts
are the `evm` column of `../vectors/formal`; `test/FormalVectors.t.sol` checks every case of logn
9 and 10 against it.

## Layout

- `src/FNDSACore.sol`: decoding, mu, hash to point, NTT, norm. The work runs on fixed memory
  addresses (13.3 KiB for 512, 23.3 KiB for 1024), saved above the free memory pointer on entry and
  restored on exit. Four coefficients per word, as 64-bit lanes, with a lazy per-lane Barrett
  reduction; h / n is kept in NTT form so the inverse NTT needs no final scaling.
- `src/Shake256.sol`: SHAKE256 with Keccak-f[1600] in Yul, six rounds unrolled per loop. Each lane
  is held as four copies of its 64 bits, so a rotation is one shift (the copies are refreshed every
  third round), and six lanes are kept complemented so chi needs 8 NOTs a round instead of 25.
  Generated by `script/keccak_yul.py`.
- `src/NTTTables.sol`: the forward twiddles, generated by `script/ntt_tables.py` from
  `../src/ntt_tables.zig`; the inverse twiddles are read from the same table.
- `script/fixtures.py`: `test/fixtures/` from `../vectors` (keys derived from the signing keys and
  checked against `keygen.txt` and `verify.txt`).

## Deploy

`script/Deploy.s.sol` deploys both verifiers and checks each on the first signature of its degree in
`vectors/verify.txt`. On a local node:

```sh
anvil --port 18545 &
forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:18545 --broadcast \
    --private-key 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
cast call 0x5FbDB2315678afecb367f032d93F642f64180aa3 "logn()(uint256)" --rpc-url http://127.0.0.1:18545
```

Each verifier is 22,017 bytes of runtime code (limit 24,576).

## Test

```sh
solidity/check
```

Regenerates `src/Shake256.sol`, `src/NTTTables.sol` and `test/fixtures/` and diffs them, builds
the Zig oracle (`test/oracle`), runs `forge fmt --check`, `forge test` with the gas snapshots
checked (`.gas-snapshot`, `snapshots/`: any change fails), the code size limit and the deploy
script. `scripts/check` runs it when `forge` is installed (required in CI on Linux).

- `Differential.t.sol`: fuzzed cases and 22 mutations (bit flips, other keys, other degree, h not
  below q, re-encoded s2, nonzero padding, long contexts, unknown hash identifiers, digests of the
  wrong length, ...) through every entry point of both degrees, each verdict against the Zig
  verifier (ffi); a fixed sweep per degree reaches every verdict and entry point.
- `Properties.t.sol`: the known answers of `vectors/` through every entry point, single bit flips,
  context and message changes, the other degree, arbitrary input never reverting, any calldata
  offset, the registry, the norm bounds.
- `Invariant.t.sol`: a handler calling the verifiers on oracle cases and arbitrary bytes: no call
  reverts and every verdict equals the oracle's.
- `Account.t.sol`, `Shake256.t.sol` (known answers), `Gas.t.sol`.

## Gas

`forge snapshot --match-contract GasTest` (figures in `snapshots/`): the index 0 known answer
("message", 7 bytes, under "domain"), gas of the external call (calldata copy included, not the
transaction's 21000 or its calldata). Before: the FN-DSA-512 verifier this replaces (legacy
pipeline). The contracts are compiled with the IR pipeline and only the Yul optimizer's cleanup
steps (`foundry.toml`); `FOUNDRY_PROFILE=legacy` gives the legacy pipeline (`snapshots/legacy`).
The full Yul optimizer sequence did not finish (over 20 minutes and 24 GB on the unrolled Keccak).

| FN-DSA-512 | Before | Legacy | via-IR |
| --- | ---: | ---: | ---: |
| encoded key | 1,292,866 | 1,160,072 | 1,043,458 |
| encoded key, external mu | 1,246,806 | 1,116,933 | 1,003,821 |
| registered key | 922,536 | 844,091 | 754,787 |
| registered key, external mu | 876,447 | 800,950 | 715,038 |
| ERC-7913, encoded key | | 1,159,939 | 1,043,580 |
| ERC-7913, registered key | | 844,211 | 754,876 |
| SHA-256 pre-hash on chain | | 1,161,939 | 1,046,802 |
| register (once per key) | 650,410 | 598,140 | 572,365 |

| FN-DSA-1024 | Legacy | via-IR |
| --- | ---: | ---: |
| encoded key | 2,287,334 | 2,052,813 |
| encoded key, external mu | 2,244,195 | 2,013,176 |
| registered key | 1,656,722 | 1,476,697 |
| ERC-7913, encoded key | 2,287,201 | 2,052,935 |
| register (once per key) | 1,120,352 | 1,067,790 |

| Phase, FN-DSA-512 | Before | via-IR |
| --- | ---: | ---: |
| decode and hash the key (7 Keccak-f) | 370,468 | 290,392 |
| mu (1 Keccak-f) | 46,340 | 39,536 |
| decode s2 | 164,433 | 110,363 |
| hash to point (9 Keccak-f) | 368,642 | 323,264 |
| forward NTT, distances 256 to 4 | 77,556 | 60,071 |
| distances 2 and 1, product, inverse 1 and 2 | 120,021 | 105,784 |
| inverse NTT, distances 4 to 256 | 77,785 | 64,918 |
| norm | 62,401 | 44,134 |

One Keccak-f[1600] costs 34,862 gas (`Shake256Test`; 39,485 before); SHAKE256 is about 60 % of a
verification.
