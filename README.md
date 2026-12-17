<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# libbpf-mojo

Use [libbpf](https://github.com/libbpf/libbpf) from Mojo on x86-64 Linux.
Start with a compiled eBPF object. Mojo code can inspect its programs, manage
its lifetime, work with maps and read ring-buffer events. A small C bridge
calls libbpf. This independent project does not compile Mojo to eBPF.
MojoBPF is a separate compiler, not a dependency. See its
[v1.0.2 XDP counter example](https://github.com/mingulov/mojobpf/tree/v1.0.2/examples/xdp_counter).

**Published runtime bundle:** [v0.2.2](https://github.com/mingulov/libbpf-mojo/releases/tag/v0.2.2).
**0.3.0 distribution:** source only. The development branch prepares this
version; check the [release page](https://github.com/mingulov/libbpf-mojo/releases)
for actual publication. Use the [source archive instructions](docs/build.md#standalone-source-archives)
and obtain the Mojo SDK from Modular. No 0.3.0 runtime bundle, wheel or SDK is
part of this distribution. See [release notes](release-notes/0.3.0.md) and
the [support envelope](docs/support.md) for what was and was not tested.

## Try it without root or a native build

From this source tree, with a [compatible Pixi](docs/build.md#mojo-only-setup)
on x86-64 Linux:

```sh
pixi run --frozen mojo run -I src examples/replay.mojo
```

```text
Bytes processed: 9007199254740993 -> 9007199254745089 (delta: 4096)
```

[The example](examples/replay.mojo) replays two synthetic counter readings
above 2⁵³. It reuses one input buffer, then reads both values as exact
`UInt64`s. This works because `decode_frame` validates the frame and copies
the payload into an owned `Frame`. The application decides what the bytes mean.

Pixi fetches the locked Mojo 1.2.0 environment on first use. The example
needs no libbpf installation, C build or kernel BPF access. You can also
[run it against the v0.2.2 modules](docs/build.md#using-the-published-modules).

## Inspect a real ELF, without loading it

With Pixi and the [small native build prerequisites](docs/build.md#passive-inspection)
installed, run from this development checkout or the corresponding source archive:

```sh
./tools/inspect
# program=inspect_demo type=6 instructions=2
# Or choose an existing eBPF ELF and its exact program name:
./tools/inspect path/to/my-program.o my_program
```

The first command builds the native bridge and opens a
[small owned XDP object](examples/inspect/README.md) from Mojo. It reads
the program type and instruction count, then closes the view and object.
Neither command loads or executes a kernel program, needs root or requires
MojoBPF. To build just the C library, use `./tools/build --bridge`.
These source-tree commands are not commands shipped in v0.2.2.

## Choose an API

- **Decode existing data:** import `decode_frame` from `libbpf_mojo`.
  Pass a byte span, start offset and exact frame length, not buffer capacity.
  The [eight-byte header](docs/abi-v1.md#batch-framing) precedes a
  payload of 1–4,096 bytes.
- **Inspect an object:** import `Object` from `libbpf_mojo.object`. With
  the native bridge, `Object.open_with_lib` parses ELF bytes without a
  kernel load. A `ProgramView` can read metadata before loading. Map
  metadata requires a successful load. See [ownership](docs/ownership.md).
- **Collect events:** `Session` from `libbpf_mojo` owns one ring and a
  group of attachments. For independent lifetimes, use `Object` with
  [links and ring consumers](docs/links-and-ring.md). Loading and attaching
  are separate operations. The [tracepoint example](examples/tracepoint/README.md)
  needs an isolated environment with collection privileges.

One poll delivers at most one frame. If only 23 bytes are available for
a 24-byte frame, the bridge writes nothing, reports the required size and
holds the record. Retry with enough space to receive it exactly once.
Other failures carry an operation, domain and signed code in `LmbError`.

See [maps and test-run](docs/maps-and-test-run.md) for ordinary and per-CPU
map operations and XDP test runs. The [session ABI](docs/abi-v1.md) and the
[generic ABI](docs/generic-abi-v1.md) define the native contracts.

## Build and test locally

Install the [native prerequisites](docs/build.md#prerequisites) first.
These commands build fixtures and run host checks without live collection:

```sh
./tools/build
./tools/test native --host-only
./tools/test mojo --host-only
./tools/test package-consumer
```

Without `--host-only`, the native and Mojo suites include live cases.
Host results do not qualify a kernel or a release artifact.
See [contributing](CONTRIBUTING.md) for the other checks,
[releasing](RELEASING.md) for packaging, and [policy](docs/policy.md)
for compatibility. Report vulnerabilities [privately](SECURITY.md).

## Licensing

The default license is Apache-2.0 WITH LLVM-exception
([license](LICENSE), [exception](LICENSES/LLVM-exception.txt)).
Per-file SPDX identifiers govern. The tracepoint probe and the
`ring_test.bpf.c` and `probe_lifecycle.bpf.c` test fixtures are
[GPL-2.0-only](LICENSES/GPL-2.0-only.txt). The shared tracepoint
wire header uses the default license. Release archives include
third-party notices and license texts.
