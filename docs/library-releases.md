# Library release verification

The `nvpn-fips-core` and `nvpn-fips-endpoint` libraries are published in
dependency order from a fixed, clean release commit. Keep the version-only
release commit separate from the tested implementation commit and confirm that
no `.rs` source files changed between them before reusing test evidence.

## Environment and pinned inputs

All tool and helper pins live in `scripts/release/inputs.json`:

- **Qualification & packaging host**: native Linux `x86_64-unknown-linux-gnu`
  with pinned Rust/Cargo `1.93.1` (`01f6ddf7588f42ae2d7eb0a2f21d44e8e96674cf`),
  Python 3.11+, Git, and pinned `git-remote-htree` `0.4.5`
  (`x86_64-unknown-linux-musl`).
- **Publisher host**: Apple Silicon macOS with Python 3.13+, Git, existing
  Hashtree/crates.io credentials, and pinned `git-remote-htree` `0.4.5`
  (`aarch64-apple-darwin`). No Cargo compilation, packaging, or source cloning
  runs on the publisher.

Verify helper SHA-256 digests against `scripts/release/inputs.json` before use;
never trust checksums fetched alongside a mutable download. Release scripts do
not install tools, expand permissions, or start a local Hashtree daemon.

## 1. Qualification

Qualify the implementation commit on Linux `x86_64-unknown-linux-gnu` with
pinned Rust `1.93.1` and default features:

```sh
CARGO_BUILD_JOBS=2 CARGO_INCREMENTAL=0 \
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 \
cargo test --locked -p nvpn-fips-core --lib
cargo test --locked -p nvpn-fips-endpoint
```

Provide a task-owned `TMPDIR` on an admitted filesystem when `/tmp` is
constrained. Retain complete logs, exit status, and pass/fail counts. Create the
version-only release commit (`Cargo.toml`, crate manifests, `Cargo.lock`,
`CHANGELOG.md`) on top of the tested commit and verify
`git diff <tested_commit> <release_commit> -- '*.rs'` is empty.

## 2. Immutable source gate

Keep machine paths, identities, lease state, and operational receipts in private
plans outside published source. Run each phase with Python optimization disabled
(never `-O`):

1. **Publish immutable source ref** (publisher host, inside the atomic host
   lease):

   ```sh
   python3 scripts/release/source-gate.py publish PRIVATE_SOURCE_PLAN
   ```

   Checks the pinned macOS `git-remote-htree` SHA-256, clean `HEAD`, and
   preexisting public refs, pushes only `<HEAD>:refs/tags/haps-source/<HEAD>`,
   verifies all preexisting refs remain unchanged, and writes
   `source-publish.json`.

2. **Independent cold verification** (Linux host, under a 1-CPU / 1-GiB /
   no-swap cgroup v2 supervisor):

   ```sh
   python3 scripts/release/source-gate.py verify-cold PRIVATE_COLD_PLAN
   ```

   Checks the pinned Linux `git-remote-htree` SHA-256 and `source-publish.json`
   digest, creates fresh empty `HTREE_CONFIG_DIR`/`HTREE_DATA_DIR` with public
   relays and Blossom read servers only (no publisher cache or local daemon),
   runs `git clone --mirror --no-local`, verifies non-shallow history, no
   alternates, preserved preexisting refs, commit/tree identity,
   `git fsck --full --strict`, and full reachable object closure. Emits
   `verify-signed-receipt.json`. Source verification failure blocks registry
   publication.

## 3. Package preparation and registry upload

Publish `nvpn-fips-core` first, then `nvpn-fips-endpoint` (binding its exact
`=X.Y.Z` core dependency):

1. **Prepare crate archive** (Linux host, under the same 1-CPU / 1-GiB /
   no-swap cgroup v2 supervisor):

   ```sh
   python3 scripts/release/prepare-package.py PRIVATE_PACKAGE_PLAN
   ```

   Runs pinned `cargo package --locked --no-verify` in an isolated
   credentialless `CARGO_HOME`, verifies every archived source file matches the
   exact Git tree blob and executable bit, and writes the producer receipt
   binding archive and normalized manifest hashes.

2. **Validate and upload** (publisher host, inside `guard-small-publish.py` and
   the atomic host lease):

   ```sh
   python3 scripts/release/upload-prepared.py PRIVATE_UPLOAD_PLAN check
   python3 scripts/release/upload-prepared.py PRIVATE_UPLOAD_PLAN publish
   ```

   `upload-prepared.py` runs pure Python without Cargo, compilation, or Git
   cloning. It verifies archive bounds, the producer receipt, clean local
   source, VCS commit/path, normalized metadata, exact dependencies, and
   `verify-signed-receipt.json`. `publish` reads the existing crates.io token,
   uploads via the registry web API without redirects, checks registry checksum
   and non-yanked visibility, and downloads the served `.crate` to assert
   `registry_byte_equal: true`. Run `scripts/release/test-guard-failures.py` to
   exercise `guard-small-publish.py` failure handling.

## 4. Release tags and branch refs

Only after both crates pass `registry_byte_equal: true`, create annotated tags
`fips-core-v<version>` and `fips-endpoint-v<version>` on the release commit,
push to GitHub, and update Hashtree refs on the publisher:

```sh
python3 scripts/release/source-gate.py publish-refs PRIVATE_REFS_PLAN
```

`publish-refs` checks both upload receipts and annotated tags, pushes the
release branch and tags **first** and the default branch (`master`) **last**
(so `git-remote-htree` leaves symbolic `HEAD` on `refs/heads/master`), and
verifies `git ls-remote --symref`.

## Claim boundaries

Source availability, source review, local test results, and registry byte
equality are separate claims. Package-byte equality proves only that the
registry serves the verified source archive; it does not audit every dependency
or claim reproducible native binaries across toolchains or platforms.
