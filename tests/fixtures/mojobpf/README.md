<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# An object that MojoBPF built

`count.elf` is the program of `examples/xdp/count.bpf.c`, written in Mojo
(`count.mojo`) and compiled with [MojoBPF](https://github.com/mingulov/mojobpf)
1.1.0. `tests/live/test_attach.py` runs the example with both objects, so it
shows that this library loads, attaches and reads what MojoBPF makes.

To build it again, in this folder:

```sh
mojobpf build --manifest mojobpf.toml --out-dir out --lockfile <your lock file>
cp out/count.bpf.o count.elf
```
