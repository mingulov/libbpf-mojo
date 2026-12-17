<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# The passive inspection fixture

`demo.elf` is a 728-byte little-endian eBPF relocatable object, compiled from
the adjacent project-owned `demo.bpf.c` (see its SPDX notice). The `xdp`
section contains a return-value move and an exit; no map, helper, packet
access, BTF, load or attachment is needed to read the metadata. The
`license` section is BPF loader metadata, not a change to the source license.

To reproduce the supplied bytes with Debian Clang 22.1.8 on x86-64 Linux,
run this from the checkout root; this is **fixture maintenance**, not a
dependency of opening an existing ELF:

```sh
clang -target bpfel -O2 -g0 -c examples/inspect/demo.bpf.c -o /tmp/lmb-demo.elf
echo 'ddaa5b5e8da4a2180d5482847355d2e7ce439e024b38edb93d486696127f1b03  /tmp/lmb-demo.elf' | sha256sum --check
```

Other BPF-capable Clang releases may produce different ELF bytes.
`tools/inspect` uses the committed file and does not invoke Clang. It asks
libbpf for program metadata before loading; `type=6` is Linux
`BPF_PROG_TYPE_XDP`, not a claim that the program can load on your kernel.
