# Solidity verifier

FN-DSA-512 (Falcon-512) verification on the EVM, with the accept and reject decisions of
`src/verify.zig` on every degree-512 input (other degrees: `InvalidKey`). Solidity 0.8.24 or later,
EVM Cancun (`mcopy`, and `tstore` in a test).

- `src/Falcon512.sol`: library. `verify(key, signature, context, message)` (raw),
  `verify(key, signature, context, hashIdentifier, message)` (`0x00` raw, `0xFE` external mu,
  otherwise the DER OID of the pre-hash), `verifyMu(key, signature, mu)`,
  `decodeKey(key)` and `verifyWithKeyData(...)` for a key decoded once. Reverts `InvalidKey`,
  `ContextTooLong`, `InvalidExternalMu` where the Zig code returns those errors. Calldata inputs.
- `src/FalconKeyRegistry.sol`: `register(key)` decodes and hashes a key once and stores the
  1088 bytes (h / 512 in NTT form, SHAKE256 of the key) as the code of a data contract, SSTORE2
  style; `verify(id, ...)` and `verifyMu(id, ...)` then read them with one `EXTCODECOPY`.
- `src/Shake256.sol`: SHAKE256 with Keccak-f[1600] in Yul, unrolled six rounds per loop. Each lane
  is held as four copies of its 64 bits, so a rotation is one shift; the copies are refreshed
  every third round. Generated, with the NTT twiddles of `src/FalconTables.sol`, by
  `tools/generate.py` (from `../src/ntt_tables.zig`).

The work runs on fixed memory addresses below `Falcon512.WORKSPACE_END` (14.4 KiB), saved above
the free memory pointer on entry and restored on exit. The NTT keeps four coefficients per word and
runs the butterflies at distances 256 to 4 on whole words with a per-lane Barrett reduction,
two levels per pass; distances 2 and 1, the product by h and their inverse share one pass.

## Test

```sh
solidity/check   # generated sources, forge fmt --check, the Zig oracle, forge test
```

`scripts/check` runs it when `forge` is installed (required in CI on Linux). The tests verify the
degree-512 signatures of `vectors/` (`verify.txt`, and the ten known answer and ten extra
signatures of `*.bin` with the keys the Zig library derives) and reject them altered (context,
message, nonce, body and key bits, headers, lengths, long contexts, external mu); compare every
verdict and error with the Zig verifier (`test/oracle`, through ffi) on fuzzed cases and mutations
(bit flips, other keys, s2 re-encoded with large coefficients, random bodies, zero s2, nonzero
padding, other hash identifiers), for both the library and the registry; check the norm bounds
(840 per coefficient of s1, zero s2, the sum at 34034726) and SHAKE256 against known answers.

## Gas

`forge test --match-contract Gas -vv`: the first degree-512 vector of `vectors/verify.txt`, a
7-byte message, gas of the external call (calldata copy included, not the transaction's 21000 or
its calldata).

| Verification                       |       Gas |
| ---------------------------------- | --------: |
| encoded key                        | 1,292,866 |
| encoded key, external mu           | 1,246,806 |
| registered key                     |   922,536 |
| registered key, external mu        |   876,447 |
| register (once per key)            |   650,410 |

| Phase                                          |     Gas |
| ---------------------------------------------- | ------: |
| decode and hash the key (7 Keccak-f)           | 370,468 |
| mu (1 Keccak-f)                                |  46,340 |
| decode s2                                      | 164,433 |
| hash to point (9 Keccak-f)                     | 368,642 |
| forward NTT, distances 256 to 4                |  77,556 |
| distances 2 and 1, product, inverse 1 and 2    | 120,021 |
| inverse NTT, distances 4 to 256                |  77,785 |
| norm                                           |  62,401 |

One Keccak-f[1600] costs 39,485 gas (`Shake256Test`); SHAKE256 is about 60 % of a verification.
