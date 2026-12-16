<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Releasing

Releases are cut by tag from a clean tree.
The `release` workflow (`.github/workflows/release.yml`)
does the rest; this file states the order so a
human can follow and audit it.

## Tag and publish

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
