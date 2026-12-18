<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Build and toolchain guide

This repository builds with a pinned Mojo toolchain managed by pixi, plus
system C tooling for the native bridge. Pinned versions live in
`toolchain.lock.json`. The `pixi.lock` file records the exact conda
package hashes.

## Mojo-only setup

To decode a frame, use the locked Mojo environment on x86-64 Linux.
The [Mojo SDK system requirements](https://mojolang.org/docs/requirements/)
include an x86-64-v3 CPU and glibc 2.34 or later.
From the root of this source tree, skip the first two commands if Pixi
can read this lock and run with `--frozen` (0.83.0 is the reference).
No system Mojo is used. If your Pixi rejects the lock, the Python installer checks the
locked download digest and puts Pixi inside the checkout.

```sh
python3 tools/install-pixi --prefix "$PWD/.pixi/bootstrap"
export PATH="$PWD/.pixi/bootstrap/bin:$PATH"
pixi run --frozen mojo --version
pixi run --frozen mojo run -I src examples/replay.mojo
```

The first run downloads missing packages. The compiler should report
`Mojo 1.2.0 (2016d0cd)`. The [counter replay](../examples/replay.mojo)
uses only the modules under `src/`. It does not open a native bridge or
require BPF privileges. The expected delta is 4,096 bytes.

## Passive inspection

| Task | Required locally | Not required |
| --- | --- | --- |
| Decode frames | Pixi and its frozen Mojo environment on a supported host | Any bridge, C compiler or BPF privilege |
| Build the developer bridge | Linux x86-64, Bash, one host C compiler/linker, CMake ≥ 3.20, GNU Make, pkg-config, Linux UAPI headers, libelf and zlib development files | Pixi, Mojo, Python, Clang's BPF backend, bpftool, patchelf, Ninja |
| Inspect an existing ELF from Mojo | Previous two rows, or matching built bridge and source modules with `--bridge` | Kernel BPF eligibility, map access, a fixture compiler |
| Build the collector, compile BPF fixtures, test and package | Locked full toolchain below, including BPF Clang, bpftool, Python, Ninja, patchelf; Docker for clean-room packaging | Kernel access for the host-only suites |
| Qualify live collection | Exact packaged artifacts, isolated suitable kernel, relevant privileges | Not part of either introductory command |

If you administer the machine, these are the one-time **package
provisioning** commands. Otherwise ask the administrator to install the
packages or use an isolated development container. Do not run Pixi, the
build, or either example as root.

Ubuntu/Debian:

```sh
sudo apt-get install gcc libc6-dev binutils cmake make pkg-config linux-libc-dev libelf-dev zlib1g-dev ca-certificates
```

Fedora:

```sh
sudo dnf install gcc glibc-devel binutils cmake make pkgconf-pkg-config kernel-headers elfutils-libelf-devel zlib-ng-compat-devel ca-certificates
```

A compatible native Clang can replace GCC. CMake 3.20 supplies
`cmake_path`. The bridge uses declarations from pinned libbpf plus normal
Linux userspace headers; kernel build headers and BTF are not required.

```sh
./tools/inspect                         # uses the supplied ELF
./tools/inspect /path/to/your.elf program_name
./tools/build --bridge                  # no Pixi, no Mojo, no package receipt
```

The supplied object prints `program=inspect_demo type=6 instructions=2`.
Other inputs report their own kernel program-type number and instruction
count. Provide an eBPF relocatable ELF and the exact libbpf program name;
an ordinary executable, malformed ELF or nonexistent name is an error.
This is program metadata, not loaded map metadata or verification that a
program is runnable. Supported architectures for this frozen Mojo
environment are not inferred from other libbpf platforms.

The developer build uses `CC` (default: `cc`) for **both** bridge and
pinned libbpf, not a release compiler/version fingerprint. First use may
download libbpf and frozen Mojo packages. The bridge verifies the same
source SHA-256 as the full build. To use a cached archive, set
`LMB_LIBBPF_ARCHIVE=/absolute/path/to/v1.7.0.tar.gz`; a hash mismatch
fails the build. Subsequent runs reuse `build/passive/`; to change compilers
or relocate a CMake build tree, start with a fresh build directory. To
reuse an already built bridge from another directory without running any
C build, use `/path/to/source/tools/inspect --bridge /path/to/libbpf_mojo.so.1
/path/to/input.elf program_name` with its matching source modules.
A shared library is executable code: select only a trusted matching bridge.
An explicitly missing or incompatible library is an error; no alternative
system library is substituted. Runtime libelf, zlib and libc still have
to resolve on that machine. See [the fixture](../examples/inspect/README.md)
and [support boundaries](support.md).

## Using the published modules

The example source is in this checkout, not in the published bundle.
To try the same code against the released modules, download
`libbpf-mojo-0.2.2.tar.gz` and `SHA256SUMS.txt` from
[v0.2.2](https://github.com/mingulov/libbpf-mojo/releases/tag/v0.2.2)
into a new `dist/try-0.2.2/` directory. From the checkout root, verify
the checksum and extract just the Mojo source:

```sh
(
  cd dist/try-0.2.2 &&
  sha256sum --check SHA256SUMS.txt &&
  tar -xzf libbpf-mojo-0.2.2.tar.gz libbpf-mojo-0.2.2/mojo
) &&
pixi run --frozen mojo run -I dist/try-0.2.2/libbpf-mojo-0.2.2/mojo examples/replay.mojo
```

Use the package's `mojo/` directory as the import root, not `src/`.
For native calls, extract the full bundle and follow its README to
select the matching bridge. The published v0.2.2 collector depends on
`run-tracepoint.sh` to put the bundled runtimes on `LD_LIBRARY_PATH`.
Do not expect its executable to find them directly after relocation.
The relative RUNPATH described below applies to this development tree.

From a source checkout, to run the passive reader against **v0.2.2** rather
than this development build, verify the published checksum as above, then
extract that release's modules and bridge together:

```sh
(
  cd dist/try-0.2.2 &&
  sha256sum --check SHA256SUMS.txt &&
  tar -xzf libbpf-mojo-0.2.2.tar.gz libbpf-mojo-0.2.2/mojo libbpf-mojo-0.2.2/lib/libbpf_mojo.so.1
) &&
pkg="$PWD/dist/try-0.2.2/libbpf-mojo-0.2.2" &&
pixi run --frozen mojo run -I "$pkg/mojo" examples/inspect/main.mojo "$pkg/lib/libbpf_mojo.so.1" examples/inspect/demo.elf inspect_demo
```

This uses neither development modules nor the collector. The host must
satisfy that published bridge's runtime library requirements. The observed
output with the matching published pair was `program=inspect_demo type=6
instructions=2`; this does not qualify every older bundle/runtime pairing.

## Prerequisites

For the full, release-receipted build and tests (not `--bridge`), install:

- System `clang` >= 21.1.8 with the BPF backend, `bpftool` >= 7.6.0,
  `gcc` >= 15.2.0 and Linux UAPI headers.
- `cmake` >= 4.2.3, `ninja` 1.13.2, `make` 4.4.1 and
  `pkg-config` reporting 2.5.1.
- `libelf` and `zlib` development headers for the pinned libbpf source
  build. Install `libelf-dev zlib1g-dev` on Ubuntu or
  `elfutils-libelf-devel zlib-ng-compat-devel` on Fedora. The native
  build checks for both with `pkg-config` and requires zlib >= 1.3.1.
- Python >= 3.14.4 for development checks, not runtime collection.
- `patchelf` >= 0.18.0 for the shipped collector's relative ELF RUNPATH.
  The build records its version. It is not needed at runtime.

Run `./tools/build --check-toolchain` before compiling. The build wrapper
installs the frozen Pixi environment as needed. Its first native build
also needs the pinned libbpf source tarball.

The full build explicitly uses Clang (GCC in sanitizer mode) for both the
bridge and its nested libbpf Make build. It never falls back to the
developer bridge when a tool or release requirement fails.

## Standalone source archives

For a published 0.3.0 prerelease, use the named project-maintained source
asset and its checksum from the same GitHub Release, not an old binary
bundle or GitHub’s autogenerated archive:

```sh
sha256sum --strict --check SHA256SUMS.txt
tar -xzf libbpf-mojo-0.3.0-source.tar.gz
cd libbpf-mojo-0.3.0
```

The archive is Git-free and needs no sibling repository. It includes
sources, example inputs, build/test scripts, docs, licenses and locks,
but not a bridge executable, Mojo compiler, or Modular runtime libraries.
To acquire the locked Mojo environment yourself from its published
channels, follow [Mojo-only setup](#mojo-only-setup). With Pixi and the
small [native prerequisites](#passive-inspection), the same checkout
commands work from this extracted directory:

```sh
MODULAR_TELEMETRY_ENABLED=0 pixi run --frozen mojo run -I src examples/replay.mojo
./tools/inspect
```

If you already installed the corresponding x86-64 Linux Mojo SDK via
[Modular’s official instructions](https://mojolang.org/install/), verify it reports `Mojo 1.2.0 (2016d0cd)`, then use it directly
instead of bootstrapping with Pixi. Activate the SDK as documented by its
provider before these commands:

```sh
export MODULAR_TELEMETRY_ENABLED=0
mojo --version
mojo run -I src examples/replay.mojo
./tools/build --bridge
mojo run -I src examples/inspect/main.mojo "$PWD/build/passive/libbpf_mojo.so.1"     "$PWD/examples/inspect/demo.elf" inspect_demo
```

Expected results are `Bytes processed: 9007199254740993 -> 9007199254745089
(delta: 4096)` and `program=inspect_demo type=6 instructions=2`.
Substitute your own ELF and its program name for the last two arguments.
No BPF program is loaded. On the first build CMake fetches the pinned
libbpf source; an offline build may use the hash-verified
`LMB_LIBBPF_ARCHIVE` as described above. These checks do not qualify live
collection or another Mojo release.

For an unpublished revision, make the same release-form archive locally
with `./tools/source-dist /path/to/new/output-directory` from its clean Git
checkout. See [releasing](../RELEASING.md) for reproducibility and approval.

## Developer runtime and source-export rehearsal

The developer export test also verifies that a self-contained export contains `native/`, `src/`, `examples/`,
`tests/`, `tools/`, documentation, licenses, and both toolchain locks.
For example, create one from a clean revision with
`git archive --prefix=libbpf-mojo-source/ HEAD | gzip -n > source.tar.gz`.
Extract it into a new directory and run `./tools/build`, then
`./tools/test native --host-only`, `./tools/test package-consumer`,
and `./tools/package` there, using the
prerequisites above. No Git metadata is required to build or package.
From a checkout, `./tools/test source-export` builds fresh HEAD exports,
including under an unrelated Git parent, and checks consumption, source
seals, timestamp refusal and repeated package determinism.

Source exports seal the declared archive inventory and record the revision
as `unknown`; they never borrow the identity or ignore rules of an enclosing
repository. Bind the complete source archive's hash to the generated runtime
archive's hash when distributing a candidate. The runtime/development bundle
contains the bridge, examples, public headers and Mojo wrappers; it is not
the full corresponding native source archive.

Archive members use `SOURCE_DATE_EPOCH` when supplied: only ASCII decimal
seconds in `0..4294967295` (at most ten digits) are accepted. Malformed or
out-of-range values fail before staging. Without an override, an owning Git
checkout uses its HEAD commit time; a Git-free source tree uses the stable
Unix epoch zero. The gzip header time is always zero. This makes repeated
packaging of the same sealed build deterministic without inventing a source
revision or using the current clock. Real Git worktrees and submodules keep
their own identities even when `.git` is a file.

## Layout and wrappers

After compiling the shipped tracepoint collector, `tools/build` replaces the
compiler's environment-specific RUNPATH with `$ORIGIN/../lib` using
`patchelf --set-rpath`. This happens before the build receipt hashes the
executable. Packaging copies those sealed bytes unchanged. Relative lookup
resolves bundled startup libraries after relocation without a development
environment or `LD_LIBRARY_PATH` override.

For development, the same executable finds the SDK through a relative
`build/lib` symlink created by `tools/build` (or `build-san/lib` for a
sanitized build). This layout lets the documented live suites launch it
without a loader environment override. The builder reuses a matching link
and refuses an existing file, directory, conflicting link or dangling link;
it never replaces that entry. This development link is not packaged: the
runtime archive has its own populated `lib/` directory. Before sealing the
receipt, the builder checks development startup resolution using the dynamic
loader without entering the collector. Recheck an existing build with
`python3 tests/package/test_development_loader.py` (set `LMB_BUILD_DIR=build-san`
for a sanitized build). Successful live collection still needs its own gate.

`tools/test package-consumer` also checks the exact shipped collector with
the system dynamic loader's `--list --inhibit-cache` mode, without entering
the program or issuing BPF calls. It verifies all packaged ELF search paths
stay within the package, checks relocated startup-library resolution with
an empty runtime tool path and no library overrides, and requires loader
refusal for missing Mojo runtimes and damaged bundled startup libraries.
System libraries remain system prerequisites; this check does not execute
collection or replace the privileged compiler-free clean-room gate.
To check retained bytes directly, run
`python3 tests/package/test_loader.py --archive /path/to/libbpf-mojo-0.3.0.tar.gz`.

| Path | Purpose |
|---|---|
| `tools/build` | Single supported build path; also `--check-toolchain` |
| `tools/test <suite>` | Suite runner; `--help` lists suites |
| `tools/package` | Standalone artifact builder |
| `tools/refresh-api-seals` | Explicitly reviewed source-hash refresh and read-only validation |
| `native/` | C bridge sources and the session and generic ABI headers |
| `src/libbpf_mojo/` | Typed Mojo owners and one internal FFI module |
| `tests/native/`, `tests/mojo/`, `tests/live/` | ABI, boundary, and live-kernel evidence |
| `examples/` | Small owned C eBPF fixtures and Mojo consumers |

Wrappers print their underlying pinned commands to the build log and return
nonzero on failure. A skipped selected test fails its suite, never
success evidence: host-only lanes declare live omissions as `NOT_RUN`
before selection, and privileged live suites report skip (exit 77),
which blocks qualification instead of passing.

After reviewing a change to a source listed in the API inventory, run
`./tools/refresh-api-seals --reviewed-source README.md --write`, substituting
the reviewed path and repeating `--reviewed-source` for each changed source.
Inspect the generated inventory and validator diffs, then run
`./tools/refresh-api-seals --check` and `./tools/test selftest` before committing.
The helper updates source and existing line-span hashes deterministically.
It refuses unreviewed source drift, changed anchor extents, and changes to the
frozen inventory's signatures, coverage mappings, upstream snapshot or schema.
It does not extract API declarations or certify that a source change preserves
semantics. Reviewers must check the source diff and anchor locations; API
meaning changes need a separate contract review and deliberate validator edits.
Public native headers, the native export map and the frozen old-consumer header
are excluded from automated refresh, even with an explicit reviewed-source flag.

## Verified toolchain probes

The following was verified against Mojo 1.1.0 by compiling and running
small probes; skill guidance alone was not trusted. Probe sources were
disposable development checks, not shipped tests.

- Integers: `UInt64`/`Int` are exact, including values above 2^53 and
  round-trips through `String`. Unsigned overflow **wraps silently** even
  in unoptimized builds.
- `std.ffi.external_call` calls linked C (a `getpid` probe returned the
  caller's PID). `std.ffi.OwnedDLHandle` loads a named `.so` at runtime
  with `get_function` and `check_symbol`; a missing library raises a
  catchable error. `get_function` takes the return type only and does not
  validate argument types.
- Files: `open()` read/write round-trips; `std.pathlib.Path.exists()`
  works; `std.os` provides `mkdir`, `listdir`, `remove`, and `getenv`.
  `os.rename` does not exist.
- `std.time.perf_counter_ns` and `std.time.sleep` compile; there is no
  `std.time.now`.
- `mojo build` offers `-O` levels (default 3), `-g` levels (default
  none), and `--sanitize address|thread`. There is no Mojo UBSan flag.

## Library behavior

Implemented: the native bridge (`native/`, frozen in `docs/abi-v1.md`)
is built with CMake plus Ninja through `tools/build`. The default
`tools/test native` requires every selected test to pass: framing,
synthetic staging, live poll/attach/map suites, owned C fixtures,
and the generic ABI probe. A required live test that exits 77, or
a probe subcase that skips, fails the suite even though CTest's own
aggregate status stays zero, so the default scope needs collection
privilege for its live selection. `tools/test native --host-only`
runs the declared offline scope under the no-BPF guard and publishes
the omitted live cases as named `NOT_RUN` lines; any skip inside
that host selection means broken provisioning and fails the run.
Sanitizer evidence: `tools/build --sanitize` configures a
separate `build-san/` tree with AddressSanitizer and UBSan using the
pinned gcc (this Ubuntu release ships no clang-21 compiler-rt);
`LMB_BUILD_DIR=build-san tools/test native --host-only` runs the
host scope there. CTest sets `ASAN_OPTIONS=allocator_may_return_null=1`
for the framing suite (it intentionally passes a giant allocation size);
repeat that variable when running the sanitizer binaries by hand.
Keep native sanitizer evidence separate from Mojo sanitizer evidence.

Implemented: the Mojo layer (`src/libbpf_mojo/`) holds one internal
FFI module with every foreign declaration plus layout assertions on
both sides, move-only session owners with deterministic
destruction, lazy native loading so import never requires
collection privileges, and explicit checked helpers wherever
external arithmetic applies. `tools/test mojo` proves it
(layout/ownership/error/batch suites plus compile-fail/pass
probes); `tools/test mojo --host-only` runs the same files
under the guard with the privilege branch declared `NOT_RUN`.

Implemented: the tracepoint example (`examples/tracepoint/`,
`tests/live/`, `tests/package/`, `tests/runner/`,
`tests/selftest/`) proves real load/attach/event flow through
Mojo, fault cleanup back to the owned-FD baseline, and
clean-room packaging. `tools/test live-tracepoint` reconciles
128 real observations on the Mojo lane and repeats them on a C
reference consumer of the identical object; `tools/test cleanup`
injects bad attach, bad object, post-first-link failure, and
interrupted poll; `tools/test package` rebuilds the tarball and
runs it in a fresh container with neither compiler nor Pixi;
`tools/test runner` and `tools/test selftest` cover runner
teardown and the Python probes without privilege. The live
suites need BPF privilege and `bpftool`, and report SKIP
without them.

## Compile-fail diagnostic checks

Compile-fail tests require a nonzero compiler exit and complete supported
text diagnostics: each located error or note has one source excerpt followed
by renderer carets. Only primary error messages can satisfy a fixture's CHECK;
notes, source excerpts, import context, final driver trailers and the fixture's
exact path do not contribute. The exact fixture path identifies its header
boundary, preserving delimiter-shaped filenames and message text. For other
paths, the supported text language reserves `: ` as a renderer separator:
unknown paths containing it require exact fixture identity. Boundary detection
includes empty or malformed coordinate/severity fields and overlapping
interpretations; multiple candidates refuse the whole invocation. Ordinary
colon punctuation in paths remains supported. The context-free Python
extraction helper also refuses these ambiguities without fixture identity. Invalid known-fixture headers never retry a later
message delimiter. A MUST-REJECT control requires an admitted primary
error whose messages all lack CHECK. Empty, truncated, unsupported or ambiguous
rendering fails either kind of fixture, even after an earlier matching error.

`./tools/test selftest` includes fake-compiler controls of the shipped matcher.
These establish diagnostic interpretation separately from fresh compilation of
all compile-fail fixtures with the pinned compiler in `./tools/test mojo`.

## Sanitizer and debugger support (Mojo 1.1.0)

Evaluated with isolated deliberately faulty fixtures on x86-64, plus
the clean suites:

- `mojo build --sanitize address` works: a Mojo heap overflow is
  caught with Mojo symbol names, and `-g` adds the exact
  `file.mojo:line`. Exit is `SIGABRT` with
  `ASAN_OPTIONS=abort_on_error=1`.
- `mojo run --sanitize address` is broken: the JIT cannot
  materialize the `__asan_*` symbols. Sanitized Mojo runs require
  an ahead-of-time `mojo build`.
- Mixed language is a real coverage gap: an uninstrumented C
  overflow called from an ASan Mojo binary is missed; the same
  object built with `-fsanitize=address` is caught with its C
  source line. Native code must be built sanitized too (the
  `build-san/` tree); a Mojo-side flag alone proves nothing about C.
- `mojo build --sanitize thread` is unusable on the tested
  machine: the runtime dies at startup inside tcmalloc
  (`MmapAligned` failure), identically on host and container and
  with ASLR disabled. No concurrent calling model is proposed
  (single-threaded synchronous owners), so ThreadSanitizer is not
  applicable; revisit if threading is introduced. There is no Mojo
  UBSan flag.
- Clean suites ahead-of-time plus ASan: 46/47 pass with zero
  sanitizer findings (including no LeakSanitizer leaks at exit).
  The one failure is the RSS-growth bound under the ASan
  quarantine allocator, a non-sanitizer invariant.
- `mojo debug` (LLDB) batch mode works and stops with the bug
  class as the stop reason; `-g` binaries carry standard debug
  sections. No system gdb/lldb is required.

## Shipped artifact baseline

- Shipped Mojo binaries build with `--target-cpu x86-64-v2`. The
  default `znver4` target emits AVX instructions that fault on
  older CPUs; the packaged artifacts must run anywhere in the
  declared baseline (verified: zero ymm/zmm instructions).
- The packaged examples need glibc >= 2.38 (measured floor across
  the bridge, trigger, reference, and Mojo collector), libelf,
  zlib, Linux >= 7.0, and BPF privilege. Same-host containers
  cannot qualify other CPUs or older userlands.
- `tools/package` records these floors in the packaged README and
  refuses sanitizer trees: `build-san/` binaries need ASan/UBSan
  runtimes and are test-only, never releasable.

## Pinned executable inputs

Every executable input that enters a build or automation
lane is either pinned to an immutable identity verified
before use, or an ambient OS-generation input verified
fail-closed against exact versions and retained in
receipts. Pinning every ambient OS byte is out of scope:
drift there is detected, not silently accepted, because
the build refuses unexpected tool versions.

Packaging-only helpers stay outside that claim as
documented ambient exceptions: `tools/package` resolves
runtime libraries through ambient `readelf` (DT_NEEDED
traversal) and `ldconfig` (system resolution), failing
closed when either is missing or errors but recording
neither version; and the `package` lane's clean-room
check drives ambient `docker` (skipped when absent,
version unrecorded) over an image whose `apt` layer
installs `libelf1t64`, `zlib1g`, and `bpftool` from the
ambient archive at image build time, likewise without
retained identities. The package `MANIFEST.json` carries
the build receipt's observed build-tool versions and
expected lines, never packaging-helper identities. These
helpers can change while every build-tool check passes,
so reproducing a byte-identical package needs the same
host toolset and the same clean-image archive state.

| Input | Immutable identity | Verified by |
|---|---|---|
| Automation actions | Full commit SHA plus the tag comment in `.github/workflows/*.yml` | Provenance gate |
| pixi installer | Versioned release tarball plus `release_sha256` in `toolchain.lock.json` | `tools/install-pixi`, provenance and input-pins gates |
| Conda toolchain | `pixi.lock` hashes with `--frozen` resolution and exact first-line checks | `tools/build` |
| libbpf source | `tarball_sha256` in `toolchain.lock.json`, mirrored in `native/CMakeLists.txt` | CMake `URL_HASH`, build receipt, provenance gate |
| Clean-room base | `ubuntu:26.04@sha256:` digest in `tests/package/Dockerfile.clean` | Docker resolution, provenance gate, package lane |
| apt tools, runner image | Verified ambient: exact versions in `toolchain.lock.json`, floors where noted | `tools/build` refusal, receipts |
| Packaging helpers (`readelf`, `ldconfig`, `docker`, clean-image apt) | Ambient exception, no recorded identity | Availability checks; documented above |

Refresh routes, one input at a time with the affected lanes
re-run:

- Actions: resolve the tag to its commit with `git ls-remote`
  against the action repository (corroborate with the
  published tag listing), then update the SHA and the tag
  comment together.
- pixi: set the new `version`, `release_asset`,
  `release_url`, and `release_sha256` together; confirm the
  digest by downloading the versioned asset independently and
  running `tools/install-pixi` from a clean prefix.
- Conda, libbpf: update the lock, the CMake mirror, and the
  recorded hashes together; the build and the provenance gate
  re-verify each side.
- Clean-room base: resolve the tag with `docker buildx
  imagetools inspect`, update the digest, and rebuild. A
  republished tag does not change the built bytes: Docker
  resolves the digest pin to the pinned manifest, so the
  lane keeps building on the pinned bytes until the pin
  is refreshed deliberately. Refresh is a freshness
  choice, not a drift refusal.
- Ambient tools: re-qualify the new versions, then update the
  expected lines in the lock; builds keep refusing anything
  else.

`build/build-receipt.json` retains the observed build-tool
versions and the consumed libbpf digest for the build; the
package `MANIFEST.json` carries the same identities into
the artifact. Neither carries packaging-helper identities:
`readelf`, `ldconfig`, `docker`, and clean-image apt inputs
leave no recorded version anywhere.

## Compiler settings

- The normal build maps the checkout root to `.` in native debug
  information and libbpf's `src/` directory to `./libbpf/src`.
  The packaged example object retains relative source locations in
  DWARF and BTF. The source-export check rejects an embedded export root
  anywhere in the runtime archive. This is not a general path scrubber:
  builders using out-of-tree SDKs must map their own include paths too
  (for example, `EXTRA_CFLAGS=-fdebug-prefix-map=/opt/sdk=./sdk` for
  libbpf on a fresh build).
- Shipped builds keep the compiler's normal safety checks enabled.
  Explicit input validation never depends on debug assertions.
- Optimization and debug info use `-O` and `-g` levels recorded in the
  build log. Sanitized Mojo runs use ahead-of-time
  `mojo build --sanitize address`, never `mojo run --sanitize`.
- The Mojo driver offers address and thread sanitizers only; native C
  additionally builds with address/undefined-behavior sanitizers. Each
  result is separate evidence: a clean native run does not prove
  Mojo-generated accesses were checked.
- No compiler internals, unfinished async, or unstable APIs are used.
  `mojo format` keeps sources canonical.

## Probe lifecycle gates

`tools/build` compiles the probe fixture and native/Mojo live consumers without
loading them. `tools/test native --host-only` and `tools/test mojo --host-only`
exercise bounded adapter seams, ownership and rollback under the permanent
no-BPF guard. These tests do not qualify missing-symbol, blacklist or lockdown
behavior on a real kernel.

In an isolated x86-64 guest, set LMB_ISOLATED_TEST_GUEST=1 and run
`tools/test live-probes`. The positive mode requires native generic probe pairs,
session tracing/probe transactions and the Mojo pair to reconcile exactly 257
explicit getpid syscalls. The fixture filters by the controller's initial-namespace thread ID and
keeps only counts. Native descriptor counts must return to their original
baseline after unload. Entry and return probes target `__x64_sys_getpid`; the
fentry fixture and session site target `__do_sys_getpid`, the BTF/ftrace function
on the selected Linux 7.0.14 test kernel. These are kernel-specific fixture
names, not a portable target guarantee. Before selecting a different kernel,
verify its exact BTF function and ftrace eligibility; a kallsyms entry alone
does not establish fentry eligibility. A target correction still needs fresh
load, attachment, ledger and cleanup evidence for that kernel and artifact.

Run the separate required negative modes with LMB_PROBE_MODE=blacklist plus
LMB_PROBE_BLACKLIST_SYMBOL set to an exact symbol from the guest's readable
kprobes blacklist, and LMB_PROBE_MODE=lockdown in a separately provisioned guest
with confidentiality lockdown active. The runner verifies those prerequisites
in memory and never logs blacklist addresses. Blacklist mode first requires a known-good attachment and clean close for each
probe kind, then requires a LIBBPF-domain refusal for the selected blacklisted
symbol. Negative receipts include the signed code, domain and operation. These
modes do not change policy or bypass lockdown. Missing prerequisites fail the selected gate. An unarmed
runner exits 77 as NOT_RUN. Preserve exact source, build receipt, fixture and
binary hashes, kernel/config/BTF identity, mode and exit code for each gate.
A positive ordinary guest run does not establish confidential-platform support.
