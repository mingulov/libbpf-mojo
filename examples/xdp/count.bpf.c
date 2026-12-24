/* SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception */
/* Count every packet an interface receives and let it pass. */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

/* 0: packets, 1: bytes. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 2);
    __type(key, __u32);
    __type(value, __u64);
} counters SEC(".maps");

static __always_inline void add(__u32 key, __u64 amount) {
    __u64 *value = bpf_map_lookup_elem(&counters, &key);
    if (value) __sync_fetch_and_add(value, amount);
}

SEC("xdp") int count_packets(struct xdp_md *ctx) {
    add(0, 1);
    add(1, ctx->data_end - ctx->data);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Apache-2.0 WITH LLVM-exception";
