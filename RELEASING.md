<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Releasing

## Before any tag

**Do not push a release tag for a source-only preview.** A matching
version tag starts publication of the runtime bundle. The workflow
attests that bundle and its checksum file. It does not publish the
corresponding source archive or bind its digest to the runtime.

The [source-export test](tests/package/test_source_export.py) checks
that a fresh export builds and can be consumed. It does not prove that
a separately prepared source archive is the one you reviewed.

Use a clean checkout. Before distributing a runtime, retain and verify
its exact [corresponding source](docs/build.md#standalone-source-archives).
Bind both SHA-256 digests to the reviewed revision and the dependency
source and license identities required by [policy](docs/policy.md).
Hold the tag until the delivery and verification path has been tested.
A branch checksum alone cannot establish what a later tag build produced.

## Current tag workflow

1. Set the new version in the manifest,
   docs and test pins. Check the expected
   archive name and consumer version in
   [the source-export test](tests/package/test_source_export.py)
   and verify the source seals. Review the
   candidate on a branch before tagging
   `vX.Y.Z`. Pushing the tag starts
   publication. The workflow marks `v0.*`
   and hyphenated tags as prereleases.
2. The workflow checks the tag against the
   package version, provisions the locked
   toolchain and runs the offline gates.
   The consumer tests and compiler-free clean
   room must agree on the exact bytes of
   `dist/libbpf-mojo-<version>.tar.gz`.
   The source-export gate must also pass.
3. It writes `SHA256SUMS.txt`, attests
   Sigstore build provenance, and uploads
   the tarball plus checksums to the tag's
   GitHub Release with generated notes. A
   rerun of the same tag fails instead of
   replacing uploaded files; rollback is a
   new tag.

Consumers pin the exact version plus
tarball hash, so a release never changes a
consumer until that pin moves deliberately.

## Rehearse the package without publishing

Use the read-only `package` workflow on a reviewed branch. Its manual
run and trusted pull-request checks use the same archive steps as
`release`: packaged consumers, a compiler-free clean room, source exports
and a final digest comparison. The only retained package artifact is
`SHA256SUMS.txt`, not a downloadable runtime bundle. Run the separate
offline, sanitizer and privileged checks on the same revision as well.

Only a tag **push** can start `release`. It rechecks the digest before
upload and refuses to create a missing tag. Neither a branch rehearsal
nor a previous checkout proves the identity of a later build. Do not
rehearse on old refs: they can contain earlier workflow definitions.
