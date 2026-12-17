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

## Publish later through GitHub Actions

Ordinary push/PR workflows are read-only and do not attest or publish.
A version-tag push alone does not run the source publisher. **Never tag an
older commit** with the removed runtime publisher, because a tag push can
use workflow definitions from the tagged revision. Before any tag, verify
that the selected green main commit contains
`.github/workflows/source-release.yml` and no `.github/workflows/release.yml`.

These are separate, explicit maintainer steps, not branch rehearsal:

1. In GitHub, create an enabled ruleset for the exact tag `v0.3.0` that
   prevents replacement or deletion. Set up the environment
   `source-release`: choose **Selected branches and tags**, allow only
   the **tag** `v0.3.0`, and list repository owner `mingulov` as a
   required reviewer. This repository expects the owner to dispatch and
   approve, so permit self-review for this environment; the publishing
   job independently checks GitHub's actual review record. Disable
   administrator bypass. An absent, implicitly created, or unprotected
   environment does not suffice.
2. With publication separately authorized, create the protected tag at
   the reviewed 40-character main commit SHA after offline, package,
   privileged and passive-first-use CI all pass. Check that the tag resolves
   to that exact commit and that no GitHub Release or draft already uses it.
   Use your normal signing procedure if you sign release tags.
3. From the repository owner account, open **Actions → source release
   0.3.0 → Run workflow** on ref `v0.3.0`, supply `expected_commit` and
   type `publish 0.3.0 source-only` for `authorization`. Alternatively,
   with `REVIEWED_SHA` set to the full verified commit:

   ```sh
   gh workflow run source-release.yml --repo mingulov/libbpf-mojo --ref v0.3.0       -f expected_commit="$REVIEWED_SHA" -f authorization='publish 0.3.0 source-only'
   ```

4. Review the Ubuntu/Fedora archive-acceptance and attestation steps.
   Approve the `source-release` deployment from the same owner account
   only if their evidence is correct. The isolated final job receives the
   already tested two files, not a rebuild. It verifies both GitHub artifact
   attestations, stages a draft, compares both GitHub asset digests to the
   prepared bytes, and then publishes the prerelease. It never replaces an
   existing release or writes tags. If a failure leaves a draft, review it
   before any new action; do not rerun or overwrite it.

GitHub attests the source archive and checksum, not a Modular SDK, compiler
or resulting locally built native binary. No attestation is published for a
branch rehearsal. A legitimate release run is needed to demonstrate real
OIDC issuance, signing, environment review and publication.

## Verify the published source and its attestation

Use an up-to-date [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify)
authenticated to GitHub. From an empty directory, with `REVIEWED_SHA` set
to the independently reviewed full commit:

```sh
repo=mingulov/libbpf-mojo
tag=v0.3.0
archive=libbpf-mojo-0.3.0-source.tar.gz
gh release download "$tag" --repo "$repo" --pattern "$archive" --pattern SHA256SUMS.txt
for asset in "$archive" SHA256SUMS.txt; do
  gh attestation verify "$asset" --repo "$repo"     --signer-workflow "$repo/.github/workflows/source-release.yml"     --source-ref "refs/tags/$tag" --source-digest "$REVIEWED_SHA"     --deny-self-hosted-runners || exit 1
done
sha256sum --strict --check SHA256SUMS.txt
```

Stop if either signature check or the checksum check fails. Verify the
source SHA from GitHub and your reviewed commit record, never solely from
the file being verified. The GitHub-generated source ZIP/tar links are
not the tested project asset.

## Runtime rehearsal is still separate

The read-only `package` workflow on a reviewed **branch** still exercises
the historical local bundle, package consumer, compiler-free clean room
and source export. It retains only a digest. It does not publish or grant
redistribution permission for the SDK or bundled runtime, and its hash is
not the source-release hash. Separate offline/sanitizer and isolated hosted
qualification also run on permitted branches and trusted PRs. Source
inspection requires none of the collection privileges.
