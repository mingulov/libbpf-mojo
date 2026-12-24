/* SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception */
/* Counters for the XDP and user probe attachment tests. */
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ptrace.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

/* Local experimental EtherType. Frames of any other type are not counted,
 * so background traffic cannot change an expected number. */
#define TEST_ETHERTYPE 0x88b5

/* 0: frames seen by count_frames, 1: frames seen by other_frames,
 * 2: function entries, 3: sum of first arguments,
 * 4: function returns, 5: sum of return values. */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 6);
    __type(key, __u32);
    __type(value, __u64);
} counts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} spare SEC(".maps");

static __always_inline void add(__u32 key, __u64 amount) {
    __u64 *value = bpf_map_lookup_elem(&counts, &key);
    if (value) __sync_fetch_and_add(value, amount);
}

static __always_inline int frame(struct xdp_md *ctx, __u32 key) {
    void *end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = (void *)(long)ctx->data;
    if ((void *)(eth + 1) <= end && eth->h_proto == bpf_htons(TEST_ETHERTYPE))
        add(key, 1);
    return XDP_PASS;
}

SEC("xdp") int count_frames(struct xdp_md *ctx) { return frame(ctx, 0); }
SEC("xdp") int other_frames(struct xdp_md *ctx) { return frame(ctx, 1); }
SEC("xdp/cpumap") int on_cpumap(struct xdp_md *ctx) { (void)ctx; return XDP_PASS; }

static __always_inline int entered(struct pt_regs *ctx) {
    add(2, 1); add(3, PT_REGS_PARM1(ctx));
    return 0;
}

SEC("uprobe") int on_entry(struct pt_regs *ctx) { return entered(ctx); }
SEC("uprobe.s") int on_entry_sleepable(struct pt_regs *ctx) { return entered(ctx); }
SEC("uretprobe") int on_return(struct pt_regs *ctx) {
    add(4, 1); add(5, PT_REGS_RC(ctx));
    return 0;
}
SEC("uprobe.multi") int on_multi(struct pt_regs *ctx) { (void)ctx; return 0; }
SEC("kprobe") int on_kprobe(struct pt_regs *ctx) { (void)ctx; return 0; }

char LICENSE[] SEC("license") = "Apache-2.0 WITH LLVM-exception";
