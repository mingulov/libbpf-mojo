<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Releasing libbpf-mojo 0.3.0 source

This is a **source-only prerelease**. The project-maintained assets are
`libbpf-mojo-0.3.0-source.tar.gz` and `SHA256SUMS.txt`. Do not upload a
runtime bundle, prebuilt bridge, collector, wheel, SDK, or Modular library.
The separate decision to distribute binaries cannot be inferred from this
procedure or from successful runtime-rehearsal CI.

## Rehearse locally without publishing

1. Review the current release PR and the exact clean main revision. Check the
   workspace version and [release-note draft](release-notes/0.3.0.md).
   Wait for ordinary CI and both clean-source matrix jobs on that revision.
2. With Git and Python ≥ 3.11, run from that checkout. Both output directories
   must be new (prefer somewhere outside the checkout):

   ```sh
   ./tools/source-dist /tmp/libbpf-mojo-release-a
   ./tools/source-dist /tmp/libbpf-mojo-release-b
   cmp /tmp/libbpf-mojo-release-a/libbpf-mojo-0.3.0-source.tar.gz \
       /tmp/libbpf-mojo-release-b/libbpf-mojo-0.3.0-source.tar.gz
   (cd /tmp/libbpf-mojo-release-a && sha256sum --strict --check SHA256SUMS.txt)
   ```

   The tool verifies that the archive contains exactly the tracked files,
   bytes and executable modes of the selected commit. It refuses dirty
   checkouts, missing release inputs, unrecognized binary content and output
   directories that already exist. The owned 744-byte passive ELF fixture
   is the only allowed binary input; its adjacent source and exact digest
   document its provenance.
3. Extract the named archive in an unrelated directory. Follow the
   [Git-free source instructions](docs/build.md#standalone-source-archives);
   verify replay and real inspection separately. Record the Git commit,
   archive SHA-256, tool versions and both results together. The tar header
   binds the archive to the Git commit; the gzip header has no filename or
   timestamp. Repeat with the same Git, Python and zlib versions for
   byte-for-byte reproduction (different compressors may encode identical
   source bytes differently). GitHub’s automatic archives are **not** the
   tested, checksummed asset.

## Publish later, only with maintainer approval

The repository has **no publishing workflow**. Ordinary GitHub workflows
are branch/PR validations with read-only tokens. Tagging the reviewed
revision does not create a release or publish any assets. **Never tag an
older commit** with the removed runtime publisher, because a tag push can
use workflow definitions from the tagged revision. Before any tag, verify
that the exact commit no longer has `.github/workflows/release.yml` and
that every required check passed on those bytes. Do not dispatch
workflows from old refs.

With separate maintainer approval, the maintainer may create the version
tag for the exact verified commit, create a **draft prerelease** in GitHub,
paste the reviewed notes and attach exactly the two verified source assets.
Verify the tag target and draft’s asset names and checksum before
publication. If that tag/release or those asset names already exist, stop
and review instead of replacing them. Do not use an automatic release
action or a branch package artifact.

## Runtime rehearsal is still separate

The read-only `package` workflow on a reviewed **branch** still exercises
the historical local bundle, package consumer, compiler-free clean room
and source export. It retains only a digest. It does not publish or grant
redistribution permission for the SDK or bundled runtime, and its hash is
not the source-release hash. Separate offline/sanitizer and isolated hosted
qualification also run on permitted branches and trusted PRs. Source
inspection requires none of the collection privileges.
