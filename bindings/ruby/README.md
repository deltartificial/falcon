# Ruby bindings

Gem `fndsa` (`falcon` is taken on RubyGems), module `Falcon`, plain Ruby over the shared library
through `fiddle`: no compiler and no other dependency. Ruby 2.6 or later.

```ruby
require "fndsa"

signing_key, verifying_key = Falcon.keygen(seed, degree: 512)       # seed: 32 bytes, SecureRandom when omitted
signature = signing_key.sign("message", context: "context")          # 40 random bytes from SecureRandom
verifying_key.verify(signature, "message", context: "context")       # true or false
signing_key.sign(digest, hash_id: Falcon::HashId::SHA256, randomness: r) # pre-hashed, explicit randomness

items = [Falcon::BatchItem.new(verifying_key, signature, "message", "context")]
Falcon.verify_batch(items, workers: 0) # [true], on every core, GVL released
batch = Falcon::Batch.new(items)       # prepared once: batch.verify(workers: 0) is one native call
signing_bytes, verifying_bytes = Falcon.keygen_encoded(seed, degree: 512) # encoded keys, not decoded
```

`Falcon::SigningKey.new(bytes)` and `Falcon::VerifyingKey.new(bytes)` decode an encoded key
(`#bytes` gives it back); `verify` returns `false` for a signature that does not verify and raises
`Falcon::Error` (with its `status`) for a bad argument. A signing key is wiped by `clear` or when
collected, and signs one signature at a time. Calls release the GVL. A `Falcon::Batch` copies the
signatures, contexts and messages of its items into one native buffer and packs the C array of
items once (`verify_batch` builds one for a single call); `keygen_encoded` returns the encoded keys
of `keygen` without decoding them.

## Library

The gem loads `FALCON_LIBRARY` when set, else the library bundled in the gem's `lib/`, else the
repository's `zig-out` build (`lib/`, or `bin/fn_dsa.dll` on Windows):

```sh
zig build -Doptimize=ReleaseFast   # at the repository root
cd bindings/ruby
rake test                          # minitest: vectors, round trips, negatives, batch
rake bench
rake native && gem build fndsa.gemspec   # bundles the library (zig build, FALCON_ZIG) into the gem
```

`rake native` honours `FALCON_ZIG` (the zig binary), `FALCON_ZIG_JOBS` (zig's `-j`) and
`FALCON_ZIG_TARGET` (a Zig `-Dtarget`, default this machine); `FALCON_GEM_PLATFORM` makes `gem
build` write a platform gem. Releases ship platform gems built that way for x86_64-linux-gnu,
aarch64-linux-gnu, x86_64-darwin, arm64-darwin and x64-mingw-ucrt (`gem install
fndsa-<version>-<platform>.gem`), and no source gem: other platforms build from git as above.

From git with Bundler, `gem "fndsa", git: "https://github.com/deltartificial/zig-fn-dsa", glob:
"bindings/ruby/*.gemspec"` installs the Ruby files only: build the library with `zig build
-Doptimize=ReleaseFast` (or download a release) and point `FALCON_LIBRARY` at it.

## Overhead

Measured again with every binding in [docs/BINDINGS.md](../../docs/BINDINGS.md).

`bench.rb` times the calls of [`bindings/bench.c`](../bench.c) (decoded keys, best of 5 rounds),
in µs per call:

| Call | C ABI | Ruby | Overhead |
| --- | --- | --- | --- |
| sign 512 | 91.33 | 100.95 | +9.6 µs (+10.5%) |
| verify 512 | 5.60 | 7.12 | +1.5 µs (+27.1%) |
| sign 1024 | 189.19 | 204.28 | +15.1 µs (+8.0%) |
| verify 1024 | 12.16 | 13.43 | +1.3 µs (+10.4%) |

Apple M4 Pro, Ruby 2.6.10 (3.4.7 alike), Zig 0.15.2, ReleaseFast; best of 3 runs alternated with `bench.c` and
the other bindings on a loaded machine. Sign gaps are mostly noise (the C baseline alone
ranged from 91 to 97 µs on sign 512); the cost per call is fiddle argument conversion: about 1.3 µs, as verify shows.
