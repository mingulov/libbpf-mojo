<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Contributing

## Where to start

Use a normal checkout with the published tags. The provenance check
resolves the versions named in the policy and changelog. If a shallow
clone lacks them, fetch the tags with `git fetch --tags`.

For a first run, try the [Mojo-only example](README.md#try-it-without-root-or-a-native-build).
For a documentation change, check links and whitespace:

```sh
./tools/test docs
git diff --check
```

## Local checks

With the [build prerequisites](docs/build.md#prerequisites) installed, these
are the unprivileged checks that CI runs:

```sh
./tools/build
./tools/test native --host-only
./tools/test mojo --host-only
./tools/test runner
./tools/test selftest
./tools/test docs
./tools/test provenance
./tools/test package-consumer
```

Run the checks relevant to your change through `./tools/test`. Use
`./tools/test --help` for the full list.
The default native and Mojo suites include
live cases. Run privileged fixtures only in a designated isolated environment.
Report what you ran and what remains untested. A skip is not a pass.
`./tools/test mojo --jobs N` sets how many Mojo programs run at once.

A change to a public prototype or constant also needs the same change in
`tests/native/abi_surface.c`, which repeats the published C surface.
Rebuild after editing sources: packaging checks the source tree against
its build receipt.

## Pull request checks

One workflow, [`ci.yml`](.github/workflows/ci.yml), checks each pull request
and then `main` after the merge. Pushing a branch without a pull request
starts nothing. The jobs run side by side:

| Job | What it checks |
| --- | --- |
| `offline` | Build, host-only native and Mojo suites, runner, self-tests, docs, provenance |
| `sanitize` | Host-only native suite with AddressSanitizer and UBSan |
| `source-export` | Two builds from a Git-free source export |
| `passive` | First use on Ubuntu and Fedora without network or privileges |
| `package` | Packaged consumers, then the compiler-free clean room |
| `privileged` | Live C tests, tracepoint, XDP, user probe and cleanup fixtures, library override refusal |
| `ci` | Passes only when every job above succeeded |

`ci` is the one required check. A skipped, cancelled or failed job fails it.
To add a job, also add it to the `needs` list of `ci` and to the job list in
`source-release.yml`. A self-test compares them.

`package` and `privileged` use the disposable runner's kernel and test the
exact head commit. For a fork or a missing head identity they stop with
**NOT RUN** before any checkout, so `ci` fails too. The other jobs still
report on the proposed merge. A maintainer can review the change and put it
on a trusted branch for live validation. Keep GitHub's fork approval
controls in place: a pull request can also change the workflow itself.

## Style and scope

- Include an SPDX header in each new source file. Preserve attribution.
- Keep application-specific probes, event meanings and reporting in the
  consumer. Keep foreign declarations inside the library.
- Add a failing behavioral test before fixing a bug. For prose changes,
  check accuracy, links, scope and whitespace instead.
- Preserve the [session ABI](docs/abi-v1.md) and
  [generic ABI](docs/generic-abi-v1.md). Layout changes need version
  handling, C static assertions and matching Mojo layout tests.
- Keep builds and documentation self-contained. A separate checkout
  should never be necessary to build the library.

## Licence acceptance

Contributions use the repository licence (Apache-2.0 WITH LLVM-exception
by default, with GPL-2.0-only files identified by their SPDX headers).
Only contribute material you have the right to license this way.
