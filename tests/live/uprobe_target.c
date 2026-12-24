/* SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception */
/* A process with known functions to trace.
 *
 * Prints its process ID, then reads one decimal count per line. For each
 * line it calls lmb_target_work that many times, with the arguments 1..count,
 * and prints "done COUNT". It ends when its input ends. */
#include <stdio.h>
#include <unistd.h>

/* Placed before lmb_target_work only to have a second symbol: a probe can
 * name one function and reach the other through an offset. */
__attribute__((noinline, used)) unsigned long lmb_target_idle(unsigned long x) {
    __asm__ volatile("" : "+r"(x));
    return x;
}

__attribute__((noinline, used)) unsigned long lmb_target_work(unsigned long x) {
    __asm__ volatile("" : "+r"(x));
    return 2 * x + 1;
}

int main(void) {
    unsigned long count;
    printf("%ld\n", (long)getpid());
    fflush(stdout);
    while (scanf("%lu", &count) == 1) {
        for (unsigned long i = 1; i <= count; i++)
            if (lmb_target_work(i) != 2 * i + 1) return 1;
        printf("done %lu\n", count);
        fflush(stdout);
    }
    return 0;
}
