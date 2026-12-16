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
are the unprivileged checks in the main offline CI job:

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
`./tools/test --help` for the full list and the [contract bundle
instructions](tests/contracts/README.md) for the optional schema check.
The default native and Mojo suites include
live cases. Run privileged fixtures only in a designated isolated environment.
Report what you ran and what remains untested. A skip is not a pass.

Some documentation and implementation files, including `README.md`, have
reviewed source hashes in the [API inventory](docs/api-coverage.json).
Use `./tools/refresh-api-seals --check` to detect drift and follow the
[reviewed refresh procedure](docs/build.md#layout-and-wrappers) when needed.
Rebuild after editing sealed inputs: packaging checks the source tree
against its build receipt.

## Pull request checks

Opening, reopening or updating a same-repository pull request tests the
exact head in two disposable GitHub-hosted jobs. The package job runs the
compiler-free clean room. The privileged job exercises only the synthetic
tracepoint and cleanup fixtures. A skipped suite, a different build commit
or a dirty live receipt blocks the check. The summary distinguishes the
selected head from GitHub's temporary merge commit.

When GitHub permits the workflows to start, a fork or missing head
identity produces **NOT RUN** before either live checkout. The offline
workflow tests the proposed merge with host-only suites, including the
package consumer. A maintainer can review the change and put it on a
trusted branch for live validation. Keep GitHub's fork approval controls
in place: a pull request can also change the workflows themselves.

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
