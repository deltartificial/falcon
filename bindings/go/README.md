# Go bindings

Package `fndsa` (cgo) over the C ABI, linking `libfn_dsa.a` statically.

```go
import fndsa "github.com/deltartificial/zig-fn-dsa/bindings/go"

var seed [fndsa.SeedSize]byte
rand.Read(seed[:]) // crypto/rand
signingKey, verifyingKey, err := fndsa.GenerateKey(fndsa.Falcon512, seed)

var randomness [fndsa.RandomnessSize]byte
rand.Read(randomness[:]) // fresh for each signature
signature, err := signingKey.Sign(randomness, []byte("context"), fndsa.HashRaw, []byte("message"))
err = verifyingKey.Verify(signature, []byte("context"), fndsa.HashRaw, []byte("message")) // nil or ErrInvalidSignature

signer := signingKey.Signer() // crypto.Signer, randomness from crypto/rand
signature, err = signer.Sign(nil, digest, &fndsa.SignerOptions{Hash: crypto.SHA256, Context: ctx})

valid := fndsa.VerifyBatch(items, 0) // []bool, on every core, as one-by-one Verify
```

Keys are decoded once (`NewSigningKey`, `NewVerifyingKey`); a `SigningKey` holds 120 KiB, signs
one signature at a time and is wiped by `Destroy` or when collected. `GenerateKeyEncoded` returns
the encoded keys of `GenerateKey` without decoding them, for keys that are stored rather than used. Errors are `fndsa.Error`
values, one per status code. Batch verification needs no copy: the inputs are pinned for the call.

## Linking

Inside this repository, `go generate` runs `zig build -Doptimize=ReleaseFast` at the root
(`zigbuild.go`; `FALCON_ZIG`: the zig binary, `FALCON_ZIG_JOBS`: zig's `-j`), and the package links
`zig-out/lib/libfn_dsa.a` with `include/fn_dsa.h`. From a clone, `replace` the module with its
`bindings/go` after `go generate`:

```sh
cd bindings/go
go generate
go test ./...           # -short skips the bulk vectors and Falcon-1024 known answers
go test -bench . -run '^$'
```

Elsewhere (the module cache holds no Zig sources; releases tag the module `bindings/go/vX.Y.Z`),
build the library or take the release's `falcon-<version>-<target>.tar.gz`, and use the
`falcon_external` tag, which links `-lfn_dsa` from the cgo flags:

```sh
zig build -Doptimize=ReleaseFast -Dcpu=baseline --prefix /opt/falcon
rm /opt/falcon/lib/libfn_dsa.so /opt/falcon/lib/libfn_dsa.dylib 2>/dev/null # link statically
CGO_CFLAGS=-I/opt/falcon/include CGO_LDFLAGS=-L/opt/falcon/lib go build -tags falcon_external
```

On Linux the package adds `-lm -lpthread`. Overhead per call: [docs/BINDINGS.md](../../docs/BINDINGS.md).
