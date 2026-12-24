/* SPDX-License-Identifier: GPL-2.0-only */

/* Socket filters whose verifier logs are long. The verifier prints every
 * instruction of every loop round, so the round count sets the log size.
 * Assembly keeps the compiler from shortening the loop. */
#include <linux/bpf.h>

#include <bpf/bpf_helpers.h>

#define LONG_LOG(rounds)                   \
    asm volatile("r6 = 0;"                 \
                 "next_%=:"                \
                 "r7 = r6;"                \
                 "r7 += 1;"                \
                 "r8 = r7;"                \
                 "r8 += 2;"                \
                 "r9 = r8;"                \
                 "r9 += 3;"                \
                 "r6 += 1;"                \
                 "if r6 < %[n] goto next_%=;" \
                 :                         \
                 : [n] "i"(rounds)         \
                 : "r6", "r7", "r8", "r9")

/* Refused: a scalar is no address. */
#define BAD_READ()                         \
    asm volatile("r1 = 0;"                 \
                 "r0 = *(u64 *)(r1 + 0);"  \
                 :                         \
                 :                         \
                 : "r0", "r1")

SEC("socket")
int accepted_huge(void *ctx) {
    (void)ctx;
    LONG_LOG(10000);
    return 0;
}

SEC("socket")
int refused_long(void *ctx) {
    (void)ctx;
    LONG_LOG(500);
    BAD_READ();
    return 0;
}

SEC("socket")
int refused_huge(void *ctx) {
    (void)ctx;
    LONG_LOG(10000);
    BAD_READ();
    return 0;
}

char LMB_LICENSE[] SEC("license") = "GPL";
