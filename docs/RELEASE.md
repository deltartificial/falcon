# Releases

`build.zig.zon` holds the one version. `scripts/version` prints it, `scripts/version check` (run
by `scripts/check`) checks that the Rust workspace (`bindings/rust/Cargo.toml` and its
`Cargo.lock`), `bindings/python/pyproject.toml`, `bindings/node/package.json`,
`bindings/java/gradle.properties`, `bindings/ruby/lib/fndsa/version.rb` and
`bindings/dotnet/Falcon/Falcon.csproj` carry the same, and `scripts/version set X.Y.Z` writes it
everywhere. Go and Swift take their versions from tags.

1. Bump on a branch: `scripts/version set 0.1.0`, then `scripts/check`.
2. Open a pull request (`chore: release 0.1.0`); merge once `check-success` is green.
3. Tag the merge commit on `main` and push the tag:

   ```sh
   git switch main && git pull
   git tag -a v0.1.0 -m v0.1.0
   git push origin v0.1.0
   ```

The `release` workflow fails unless the tag is `v` followed by the version of `build.zig.zon`.
It runs the tests, cross-compiles with Zig (ReleaseFast, baseline CPU) for `x86_64-linux-gnu`,
`aarch64-linux-gnu`, `x86_64-macos`, `aarch64-macos` and `x86_64-windows`, and creates the
GitHub release (a prerelease for versions such as `0.1.0-rc.1`) with:

- `falcon-<version>-<target>.tar.gz` (`.zip` for Windows), each holding `include/falcon.h`,
  `docs/ABI.md` and the libraries: `lib/libfalcon.a` and `lib/libfalcon.so` or
  `lib/libfalcon.dylib`; on Windows `lib/falcon_static.lib`, `bin/falcon.dll` and its import
  library `lib/falcon.lib`.
- `SHA256SUMS`, the SHA-256 of every archive.

Verify a download:

```sh
gh release download v0.1.0 --dir falcon-v0.1.0
cd falcon-v0.1.0 && sha256sum -c SHA256SUMS    # macOS: shasum -a 256 -c SHA256SUMS
```
