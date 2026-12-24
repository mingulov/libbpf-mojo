<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Releasing libbpf-mojo source

Releases are **source only**. The version is the workspace
version in [pixi.toml](pixi.toml), and the tag is `v` plus that version.
Nothing else in the workflows or tests repeats it. To start a new version,
change `pixi.toml` and add a file named after it in `release-notes/`. The
commands below read it once, from the checkout root:

```sh
version="$(python3 -c 'import tomllib; print(tomllib.load(open("pixi.toml", "rb"))["workspace"]["version"])')"
```

The project-maintained assets are `libbpf-mojo-$version-source.tar.gz` and
`SHA256SUMS.txt`. Do not upload a runtime bundle, prebuilt bridge, collector,
wheel, SDK, or Modular library.
The separate decision to distribute binaries cannot be inferred from this
procedure or from successful runtime-rehearsal CI.

## Rehearse locally without publishing

1. Review the current release PR and the exact clean main revision. Check the
   workspace version and its draft in `release-notes/`. Wait for the `ci`
   check on that revision.
2. With Git and Python ≥ 3.11, run from that checkout. Both output directories
   must be new (prefer somewhere outside the checkout):

   ```sh
   ./tools/source-dist /tmp/libbpf-mojo-release-a
   ./tools/source-dist /tmp/libbpf-mojo-release-b
   cmp "/tmp/libbpf-mojo-release-a/libbpf-mojo-$version-source.tar.gz" \
       "/tmp/libbpf-mojo-release-b/libbpf-mojo-$version-source.tar.gz"
   (cd /tmp/libbpf-mojo-release-a && sha256sum --strict --check SHA256SUMS.txt)
   ```

   The tool verifies that the archive contains exactly the tracked files,
   bytes and executable modes of the selected commit. It refuses dirty
   checkouts, missing release inputs, unrecognized binary content and output
   directories that already exist. Only two binary files are allowed, each
   with its checksum in the tool and its source beside it:
   `examples/inspect/demo.elf` and `tests/fixtures/mojobpf/count.elf`.
3. Extract the named archive in an unrelated directory. Follow the
   [Git-free source instructions](docs/build.md#standalone-source-archives);
   verify replay and real inspection separately. Record the Git commit,
   archive SHA-256, tool versions and both results together. The tar header
   binds the archive to the Git commit; the gzip header has no filename or
   timestamp. Repeat with the same Git, Python and zlib versions for
   byte-for-byte reproduction (different compressors may encode identical
   source bytes differently). GitHub’s automatic archives are **not** the
   tested, checksummed asset.

## Publish

Pushing a version tag publishes the release. Nobody is asked again, so the
tag is the approval.

1. Wait until the `ci` run of the `main` commit is green. The release
   workflow checks that run and each of its jobs.
2. Rehearse on `main`. This checks and builds, and publishes nothing:

   ```sh
   gh workflow run source-release.yml --repo mingulov/libbpf-mojo --ref main
   ```

3. Tag that commit and push the tag:

   ```sh
   git tag -s "v$version" -m "libbpf-mojo $version" "$REVIEWED_SHA"
   git push origin "v$version"
   ```

The workflow builds the archive, tests it in clean Ubuntu and Fedora
containers, attests both files, stages a draft, compares the stored files
with the tested ones and publishes. It never replaces a release. If it stops,
it has published nothing: fix the reason and re-run the failed jobs. Delete a
leftover draft first.

A ruleset keeps `v*` tags from being moved or deleted. A wrong tag therefore
stays: use the next version. **Never tag a commit that contains
`.github/workflows/release.yml`**, the removed runtime publisher.

GitHub attests the source archive and checksum, not a Modular SDK, compiler
or resulting locally built native binary. No attestation is published for a
rehearsal.

## Verify the published source and its attestation

Use an up-to-date [GitHub CLI](https://cli.github.com/manual/gh_attestation_verify)
authenticated to GitHub. From an empty directory, with `REVIEWED_SHA` set
to the independently reviewed full commit:

```sh
repo=mingulov/libbpf-mojo
version=X.Y.Z  # the release to verify
tag="v$version"
archive="libbpf-mojo-$version-source.tar.gz"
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

The read-only `package` job of the CI workflow still exercises the
historical local bundle, package consumer and compiler-free clean room. It
retains only a digest. It does not publish or grant redistribution
permission for the SDK or bundled runtime, and its hash is not the
source-release hash. The other CI jobs cover the offline, sanitizer, source
export and live kernel checks. Source inspection requires none of the
collection privileges.
