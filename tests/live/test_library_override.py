#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""LMB_NATIVE_LIB must not reach a binary that gained a file capability.

Builds a small consumer, points LMB_NATIVE_LIB at a library that announces
when it is loaded, and runs the consumer as an ordinary user. The plain
binary loads the library, which proves the override and the announcement
work. The same binary with cap_net_raw=ep must fail with EPERM and must not
load it. Loads no BPF program. Needs setcap and passwordless sudo for that
one command.

Usage: test_library_override.py MOJO-COMMAND...
Exit 0 on pass, 77 when setcap or sudo is unavailable, 1 on failure.
"""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
LOADED = "OVERRIDE-LIBRARY-LOADED"
# Operation open, domain bridge, code -EPERM.
REFUSED = "OPEN-ERROR 1 4 -1"
LIBRARY = """#include <unistd.h>
__attribute__((constructor)) static void announce(void) {
    static const char text[] = "%s\\n";
    if (write(1, text, sizeof(text) - 1) < 0) _exit(9);
}
""" % LOADED


def run(command, **kwargs):
    proc = subprocess.run([str(part) for part in command], cwd=ROOT, text=True, timeout=600,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **kwargs)
    print("+ %s [exit %d]\n%s" % (" ".join(map(str, command)), proc.returncode,
                                  proc.stdout.strip()), flush=True)
    return proc


def main(mojo):
    if not mojo:
        print(__doc__)
        return 2
    if os.geteuid() == 0:
        print("FAIL library-override: run as an ordinary user, not as root")
        return 1
    setcap = shutil.which("setcap", path=os.environ["PATH"] + ":/usr/sbin:/sbin")
    if setcap is None or shutil.which("sudo") is None \
            or run(["sudo", "-n", "true"]).returncode:
        print("SKIP library-override: needs setcap and passwordless sudo")
        return 77
    # Stay in the build tree: a nosuid /tmp would drop the capability.
    build = ROOT / os.environ.get("LMB_BUILD_DIR", "build")
    with tempfile.TemporaryDirectory(prefix="library-override-", dir=build) as work:
        work = Path(work)
        source, library = work / "announce.c", work / "announce.so"
        plain, capable = work / "plain", work / "capable"
        source.write_text(LIBRARY)
        for command in (
                ["cc", "-shared", "-fPIC", "-o", library, source],
                [*mojo, "build", "-I", "src", "--target-cpu", "x86-64-v2", "-o", plain,
                 "tests/live/library_override.mojo"],
                ["cp", plain, capable],
                ["sudo", "-n", setcap, "cap_net_raw=ep", capable]):
            if run(command).returncode:
                print("FAIL library-override: setup failed")
                return 1
        env = dict(os.environ, LMB_NATIVE_LIB=str(library))
        control = run([plain], env=env)
        if LOADED not in control.stdout or REFUSED in control.stdout:
            print("FAIL library-override: the plain binary did not load the library")
            return 1
        guarded = run([capable], env=env)
        if guarded.returncode or guarded.stdout.split("\n") != [REFUSED, ""]:
            print("FAIL library-override: want only %r from the capable binary" % REFUSED)
            return 1
    print("PASS library-override: loaded without a capability, refused with one")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
