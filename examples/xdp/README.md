<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Count packets with XDP

`count.bpf.c` counts every packet and byte that a network interface receives
and lets each packet pass. `main.mojo` loads it, attaches it to the interface
you name and prints the counters once a second.

It needs root and changes a live interface, so try it in a network namespace
on a machine you can spare. Packets keep flowing: the program returns
`XDP_PASS` for all of them.

```sh
./tools/build
sudo ip netns add demo
sudo ip netns exec demo ip link set lo up
sudo ip netns exec demo ./build/examples/xdp_main \
    build/libbpf_mojo.so.1 build/examples/xdp_count.bpf.o lo 5 &
sudo ip netns exec demo ping -c 3 127.0.0.1
wait
sudo ip netns del demo
```

The program first lists what the object contains, then prints lines such as
`packets 6 bytes 588`. The last argument is the number of seconds; without it
the program runs until you press Ctrl-C. The kernel detaches the XDP program
when the process ends, however it ends.

If another XDP program already holds the interface, the example reports that
and leaves the other program attached.
