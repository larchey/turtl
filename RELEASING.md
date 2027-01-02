# Releasing turtl

A turtl release is a folder that anyone can check offline: the crate, the source, a parts list
(SBOM), the evidence of the checks, and an ML-DSA-87 signature over all of it, made with turtl
itself. This file describes the process. It publishes nothing: putting the folder on a GitHub
release, or the crate on crates.io, is a separate step that needs the maintainer's decision.

## Make a release folder

On a clean checkout of the commit to release (normally a version tag):

```sh
release/pack.sh OUT /path/to/release-key.pem
```

`pack.sh` checks out the commit into a worktree of its own, so uncommitted changes never reach a
release, and writes:

| File                          | What it is                                                              |
|-------------------------------|-------------------------------------------------------------------------|
| `turtl-V.crate`               | the crate, exactly as `cargo package --locked` makes and builds it      |
| `turtl-V-src.tar.gz`          | the whole tree at the commit (`git archive`, reproducible gzip)         |
| `turtl-V.cdx.json`            | CycloneDX 1.6 SBOM (`release/sbom.py`)                                  |
| `evidence/test.log`           | the full `cargo test --release --locked --all-features` run, with its command and commit |
| `evidence/versions.txt`       | commit, commit time, toolchain, Cargo.lock hash, build machine          |
| `release-key.pub.pem`         | the release public key (SubjectPublicKeyInfo PEM, RFC 9881)             |
| `SHA256SUMS`                  | SHA-256 of every file above                                             |
| `SHA256SUMS.sig`              | ML-DSA-87 signature on `SHA256SUMS`, empty context (FIPS 204)           |

The SBOM lists every crate that can be compiled into turtl (normal dependencies, all features,
every target), each with the SHA-256 that Cargo.lock records for it, and the dependency graph. The
crate itself is the top component, with the SHA-256 of the `.crate` file. It is built offline from
`cargo metadata --locked` and `Cargo.lock`; the same commit gives the same bytes. It validates
against the published CycloneDX 1.6 schema.

The signature is made by `release/tool` (`turtl-release`), a small program outside the published
crate that signs with turtl's own ML-DSA-87 and checks each signature before writing it. The keys
are standard PKCS #8 and SubjectPublicKeyInfo PEM, so OpenSSL 3.5 reads them too.

## Check a release folder

```sh
release/verify.sh FOLDER FINGERPRINT
```

with no network. `FINGERPRINT` is the SHA-256 of the release key's DER public key, taken from
somewhere other than the release (see below). `verify.sh` checks that the key file in the folder
is exactly one `PUBLIC KEY` block in standard PEM (so the key it fingerprints is the only key a
verifier can read from it) and has that fingerprint, that the signature is valid, that every file
matches `SHA256SUMS` with none added, removed or linked, and that the SBOM names the crate in the
folder by its hash and lists exactly crates from the `Cargo.lock` packaged inside it. It verifies
the signature with OpenSSL 3.5 or later when that is installed, and with `turtl-release` when
`TURTL_RELEASE_BIN` names it; every verifier present must agree. By hand, with OpenSSL 3.5:

```sh
openssl pkey -pubin -in release-key.pub.pem -outform DER | sha256sum     # the fingerprint
openssl pkeyutl -verify -pubin -inkey release-key.pub.pem -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.sig
sha256sum --strict -c SHA256SUMS
```

## Test the process

```sh
release/selftest.sh
```

makes a throwaway ML-DSA-87 key in memory (`/dev/shm`), packs the commit checked out with it
(skipping the test run), checks the folder with `verify.sh` with the network cut off (`unshare`),
and then checks that `verify.sh` refuses a changed crate, source archive or test log, an added,
removed or linked file, rewritten sums, a damaged signature, everything re-signed by another key,
the wrong fingerprint, the pinned key in a decoy block ahead of another key that signed, and an
SBOM that names another crate hash or a dependency missing from Cargo.lock even when signed again
with the right key. The key is deleted at the end. CI runs it on every change. OpenSSL 3.5.10 was
also checked by hand against a test folder: the same fingerprint, `Signature Verified
Successfully`, and a failure on a changed `SHA256SUMS`.

## The signing key

No real key exists yet, and none was used: every test used throwaway keys. Which key signs real
releases, and where it lives, is the maintainer's decision. The choices:

1. **An ML-DSA-87 key file on an offline machine**, signing with `turtl-release`. Simplest, and
   the key never meets the network, but a file can be copied.
2. **ML-DSA-87 in a hardware token or HSM** through OpenSSL 3.5 and a PKCS #11 provider. The key
   cannot be copied out. One would have to be bought after checking that it signs ML-DSA-87; the
   signature format is the same, so `verify.sh` does not change.
3. **Also a classical signature** (Ed25519 with `ssh-keygen -Y sign`) for verifiers without
   OpenSSL 3.5 or turtl. It is not post-quantum, so it should not replace the ML-DSA-87 one.
4. **LMS** (hash-based, which CNSA 2.0 names for software and firmware signing). turtl can verify
   LMS but not sign with it, and LMS signing needs its state kept safely between signatures.

Whichever is chosen, publish its fingerprint apart from the releases, for example in this README,
on the project site and in a signed letter, because the copy of the key inside a folder proves
nothing on its own.

## Not done

Reproducible builds of the crate by a second machine are not checked. The SBOM covers Rust
crates; it does not cover the Rust toolchain that builds them (its version is in
`evidence/versions.txt`).
