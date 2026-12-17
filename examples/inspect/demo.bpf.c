// SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
// Passive fixture only. Two BPF instructions: put 2 in r0 and return.
__attribute__((section("xdp"), used))
int inspect_demo(void *unused) { (void)unused; return 2; }
__attribute__((section("license"), used))
char fixture_license[] = "Apache-2.0 WITH LLVM-exception";
