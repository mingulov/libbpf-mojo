<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# The passive inspection fixture

`demo.elf` is a 744-byte little-endian eBPF relocatable object, compiled from
the adjacent project-owned `demo.bpf.c` (see its SPDX notice). The `xdp`
section contains a return-value move and an exit; no map, helper, packet
access, BTF, load or attachment is needed to read the metadata. The
`license` section also says `Apache-2.0 WITH LLVM-exception`; it does not claim a
different license for the object.

To reproduce the supplied bytes with Debian Clang 22.1.8 on x86-64 Linux,
run this from the checkout root; this is **fixture maintenance**, not a
dependency of opening an existing ELF:

```sh
clang -target bpfel -O2 -g0 -c examples/inspect/demo.bpf.c -o /tmp/lmb-demo.elf
echo '587cc60491a13d714aa626689c038e3a4dbe7ce82209be4deb49992be85936d9  /tmp/lmb-demo.elf' | sha256sum --check
```

Other BPF-capable Clang releases may produce different ELF bytes.
`tools/inspect` uses the committed file and does not invoke Clang. It asks
libbpf for program metadata before loading; `type=6` is Linux
`BPF_PROG_TYPE_XDP`, not a claim that the program can load on your kernel.

## What has been exercised

The `passive` job of the [CI workflow](https://github.com/mingulov/libbpf-mojo/actions/workflows/ci.yml)
prints the exact commit, base image digest, libc and tool versions. Each
image tests both a Git checkout and a Git-free export of those bytes. It
runs unprivileged with networking disabled, with BPF/perf operations
forbidden, and without an ambient Mojo, Clang, bpftool or patchelf.

The following are measured first-use environments (x86-64, frozen
Mojo 1.2.0). Both passed replay, real ELF metadata, caller-selected files,
rejected inputs, compiler-selection proof and a warm build without
recompilation. These records are for `d242e7c`; that revision's fixture
has the same two instructions but predates the license-metadata correction.
Use the workflow for results for another revision; these are not binary
distribution or live-kernel support promises.

| Userspace and record | glibc | GCC | CMake | Make | pkg-config | Python (test harness) |
| --- | --- | --- | --- | --- | --- | --- |
| [Ubuntu 24.04.5](https://github.com/mingulov/libbpf-mojo/actions/runs/50065461243/job/154346897381) | 2.39 | 13.3.0 | 3.28.3 | 4.3 | 1.8.1 | 3.12.3 |
| [Fedora 44](https://github.com/mingulov/libbpf-mojo/actions/runs/50065461243/job/154346896970) | 2.43 | 16.2.1 | 4.3.0 | 4.4.1 | 2.5.1 | 3.14.11 |
