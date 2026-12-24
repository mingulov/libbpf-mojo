#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""XDP and user probe attachment on the running kernel.

Everything happens in a network namespace that this process creates for
itself. Its interfaces, and any XDP program on them, disappear with it.

Every expected number has its control: the same packets or calls are made
before attachment and after the link closes, and must not be counted. The
packets are also read on the receiving interface, so a zero count means
that the program did not run, not that nothing was sent.
"""

import json
import os
import re
import select
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import liveutil  # noqa: E402
from liveutil import Fail, need_file, reap  # noqa: E402

BUILD = os.path.join(liveutil.ROOT, liveutil.BUILD_DIR)
OBJECT = os.path.join(BUILD, "fixtures", "attach_targets.bpf.o")
TARGET = os.path.join(BUILD, "uprobe_target")
STRIPPED = os.path.join(BUILD, "uprobe_target_stripped")
DRIVER = os.path.join(liveutil.EXAMPLES, "attach_driver")
EXAMPLE = os.path.join(liveutil.EXAMPLES, "xdp_main")
EXAMPLE_OBJECT = os.path.join(liveutil.EXAMPLES, "xdp_count.bpf.o")
# The same program in Mojo, compiled by MojoBPF.
MOJO_OBJECT = os.path.join(liveutil.ROOT, "tests/fixtures/mojobpf/count.elf")

AUTO, GENERIC, NATIVE = 0, 1, 2
# IFLA_XDP_ATTACHED: how the kernel says it runs the program.
NONE, IN_DRIVER, IN_STACK = 0, 1, 2
ETHERTYPE = 0x88B5
TIMEOUT_S = 30
WORK = "lmb_target_work"
# Kernel names hold 15 characters.
OUR_NAMES = frozenset((
    "count_frames", "other_frames", "on_cpumap", "on_entry", "on_entry_sleepa",
    "on_return", "on_multi", "on_kprobe", "counts", "spare",
    "count_packets", "counters"))


def run(*args):
    done = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          text=True, timeout=TIMEOUT_S)
    if done.returncode != 0:
        raise Fail("%s: %s" % (" ".join(args), done.stdout.strip()))
    return done.stdout


def equal(got, want, label):
    if got != want:
        raise Fail("%s: got %r, want %r" % (label, got, want))
    print("ok %s: %r" % (label, got))


def eventually(check, want, label):
    deadline = time.monotonic() + TIMEOUT_S
    while check() != want and time.monotonic() < deadline:
        time.sleep(0.05)
    equal(check(), want, label)


class Lines:
    """A child process that answers each input line with one line."""

    live = []

    def __init__(self, *args):
        self.proc = subprocess.Popen(args, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True, bufsize=1)
        Lines.live.append(self)
        self.first = self.read()

    def read(self):
        if not select.select([self.proc.stdout], [], [], TIMEOUT_S)[0]:
            raise Fail("%r gave no answer" % self.proc.args)
        line = self.proc.stdout.readline()
        if not line:
            raise Fail("%r ended with %r" % (self.proc.args, self.proc.wait(TIMEOUT_S)))
        return line.rstrip("\n")

    def ask(self, *words):
        self.proc.stdin.write(" ".join(str(word) for word in words) + "\n")
        return self.read()

    def end(self):
        """End of input: the process must finish by itself."""
        self.proc.stdin.close()
        equal(self.proc.wait(TIMEOUT_S), 0, "clean exit")
        reap(self.proc)
        Lines.live.remove(self)


class Driver(Lines):
    """The Mojo process that owns an object and its links."""

    def __init__(self):
        before = owned_ids()
        super().__init__(DRIVER, OBJECT, liveutil.NATIVE_LIB)
        equal(self.first, "ok loaded", "load")
        self.made = owned_ids() - before
        self.links = 0

    def attach(self, *words):
        equal(self.ask(*words), "ok", "attach " + " ".join(str(w) for w in words[:2]))
        self.links += 1
        return self.links - 1

    def refused(self, words, domain, code, *parts):
        answer = self.ask(*words)
        found = re.match(r"error (\d+) (\d+) (-?\d+) (.*)", answer)
        if not found:
            raise Fail("%r was not refused: %r" % (words, answer))
        equal([int(n) for n in found.groups()[:3]], [10, domain, code], "refusal")
        for part in parts:
            if part not in found[4]:
                raise Fail("message lacks %r: %s" % (part, found[4]))
        print("ok message: %s" % found[4])

    def close(self, link):
        equal(self.ask("close", link), "ok", "close")

    def counts(self):
        words = self.ask("counts").split()
        if words[0] != "ok" or len(words) != 7:
            raise Fail("counts: %r" % words)
        return [int(word) for word in words[1:]]

    def one_id(self, kind, name):
        """The kernel ID of a program or map that this process loaded."""
        found = [row["id"] for row in liveutil.bpftool_rows(kind)
                 if row.get("name") == name and (kind, row["id"]) in self.made]
        if len(found) != 1:
            raise Fail("expected one %s %s, found %r" % (kind, name, found))
        return found[0]


def owned_ids():
    return {(kind, row["id"]) for kind in ("prog", "map")
            for row in liveutil.bpftool_rows(kind) if row.get("name") in OUR_NAMES}


def dumped_counts(map_id):
    """The same counters, read by bpftool instead of the library."""
    values = [0] * 6
    for row in json.loads(run("bpftool", "-j", "map", "dump", "id", str(map_id))):
        key, value = (bytes(int(byte, 16) for byte in row[part]) for part in ("key", "value"))
        values[int.from_bytes(key, "little")] = int.from_bytes(value, "little")
    return values


def make_pair():
    run("ip", "link", "add", "lmb0", "type", "veth", "peer", "name", "lmb1")
    for name in ("lmb0", "lmb1"):
        run("ip", "link", "set", name, "up")

    def ready():
        return [json.loads(run("ip", "-j", "link", "show", "dev", name))[0]["operstate"]
                for name in ("lmb0", "lmb1")]
    eventually(ready, ["UP", "UP"], "veth pair")


def xdp_state(name="lmb0"):
    """How an XDP program runs on the interface, and its ID, from the kernel."""
    xdp = json.loads(run("ip", "-j", "-d", "link", "show", "dev", name))[0].get("xdp") or {}
    return xdp.get("mode", NONE), (xdp.get("prog") or {}).get("id")


def send(count):
    """Send frames from lmb1 and see every one of them arrive on lmb0."""
    any_type = socket.htons(ETHERTYPE)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, any_type) as inbox, \
            socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0) as outbox:
        inbox.bind(("lmb0", ETHERTYPE))
        inbox.settimeout(TIMEOUT_S)
        outbox.bind(("lmb1", 0))
        for number in range(count):
            frame = struct.pack("!6s6sHI", b"\xff" * 6, b"\x02" + b"\0" * 5,
                                ETHERTYPE, number).ljust(60, b"\0")
            outbox.send(frame)
            # One at a time, so that no queue can overflow. XDP runs before
            # this socket sees the frame: its count is final here.
            if inbox.recv(2048)[14:18] != struct.pack("!I", number):
                raise Fail("frame %d did not arrive in order" % number)


def test_xdp_counts_packets():
    for mode, where in ((GENERIC, IN_STACK), (AUTO, IN_DRIVER), (NATIVE, IN_DRIVER)):
        driver = Driver()
        send(25)
        equal(driver.counts(), [0] * 6, "nothing counted before attachment")
        link = driver.attach("xdp", "count_frames", "lmb0", mode)
        equal(xdp_state(), (where, driver.one_id("prog", "count_frames")), "mode %d" % mode)
        send(100)
        equal(driver.counts()[:2], [100, 0], "frames counted")
        driver.close(link)
        equal(xdp_state(), (NONE, None), "detached by close")
        send(25)
        equal(driver.counts()[:2], [100, 0], "nothing counted after close")
        again = driver.attach("xdp", "count_frames", "lmb0", mode)
        send(7)
        equal(driver.counts()[:2], [107, 0], "attached again")
        driver.close(again)
        driver.end()


def test_xdp_refusals():
    driver = Driver()
    driver.refused(("xdp", "count_frames", "lmb9", AUTO), 1, -19, "'lmb9'")
    # The loopback driver has no XDP support of its own.
    driver.refused(("xdp", "count_frames", "lo", NATIVE), 3, -95, "does not support")
    link = driver.attach("xdp", "count_frames", "lo", AUTO)
    equal(xdp_state("lo")[0], IN_STACK, "automatic mode without driver support")
    driver.close(link)
    driver.end()


def test_second_program_is_refused():
    first, second = Driver(), Driver()
    link = first.attach("xdp", "count_frames", "lmb0", GENERIC)
    held = xdp_state()
    for mode in (GENERIC, AUTO, NATIVE):
        answer = second.ask("xdp", "other_frames", "lmb0", mode)
        # The kernel says busy, or that the other mode is in use.
        if not re.match(r"error 10 3 -(16|17) .*another XDP program", answer):
            raise Fail("second attachment in mode %d: %r" % (mode, answer))
        print("ok refused: %s" % answer)
    equal(xdp_state(), held, "first program stays")
    send(40)
    equal(first.counts()[:2], [40, 0], "first program still counts")
    equal(second.counts()[:2], [0, 0], "second program never ran")
    first.close(link)
    link = second.attach("xdp", "other_frames", "lmb0", GENERIC)
    send(3)
    equal(second.counts()[:2], [0, 3], "second program after the first left")
    second.close(link)

    # The holder can also be a program that another tool attached.
    program = second.one_id("prog", "other_frames")
    run("bpftool", "net", "attach", "xdpgeneric", "id", str(program), "dev", "lmb0")
    first.refused(("xdp", "count_frames", "lmb0", GENERIC), 3, -16, "another XDP program")
    equal(xdp_state(), (IN_STACK, program), "the other tool's program stays")
    send(5)
    equal(second.counts()[:2], [0, 8], "the other tool's program still counts")
    equal(first.counts()[:2], [40, 0], "refused program never ran")
    run("bpftool", "net", "detach", "xdpgeneric", "dev", "lmb0")
    first.end()
    second.end()


def test_interface_disappears():
    for mode in (GENERIC, NATIVE):
        driver = Driver()
        link = driver.attach("xdp", "count_frames", "lmb0", mode)
        send(2)
        run("ip", "link", "del", "lmb0")
        driver.close(link)
        driver.close(link)
        equal(driver.counts()[:2], [2, 0], "object works after the interface is gone")
        make_pair()
        driver.end()


def test_xdp_outlives_object_and_owner_exit():
    driver = Driver()
    link = driver.attach("xdp", "count_frames", "lmb0", GENERIC)
    counts, program = driver.one_id("map", "counts"), driver.one_id("prog", "count_frames")
    equal(driver.ask("release"), "ok", "views closed, object given up")
    send(30)
    equal(dumped_counts(counts)[:2], [30, 0], "link works without them")
    equal(xdp_state(), (IN_STACK, program), "still attached")
    driver.close(link)
    equal(xdp_state(), (NONE, None), "detached by close")
    eventually(lambda: bool(driver.made & owned_ids()), False, "last link frees the object")
    driver.end()

    driver = Driver()
    driver.attach("xdp", "count_frames", "lmb0", GENERIC)
    driver.proc.kill()
    driver.proc.wait(TIMEOUT_S)
    eventually(xdp_state, (NONE, None), "detached when the owner is killed")


def test_example():
    run_example(EXAMPLE_OBJECT)


def test_example_with_an_object_from_mojobpf():
    run_example(MOJO_OBJECT)


def run_example(path):
    command = [EXAMPLE, liveutil.NATIVE_LIB, path, "lmb0"]
    proc = subprocess.Popen(command + ["3"], stdout=subprocess.PIPE, text=True)
    try:
        lines = [proc.stdout.readline().strip() for _ in range(3)]
        equal(lines, ["program count_packets", "map counters", "attached to lmb0"], "example start")
        send(50)
        out, _ = proc.communicate(timeout=TIMEOUT_S)
        equal(proc.returncode, 0, "example exit")
    finally:
        reap(proc)
    rows = re.findall(r"packets (\d+) bytes (\d+)", out)
    # The interface may also receive packets that the system sends.
    if len(rows) != 3 or int(rows[-1][0]) < 50 or int(rows[-1][1]) < 50 * 60 \
            or not out.endswith("detached\n"):
        raise Fail("example output: %r" % out)
    print("ok example: %r" % (rows,))
    equal(xdp_state(), (NONE, None), "example detached")

    proc = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)
    try:
        for _ in range(4):
            line = proc.stdout.readline()
        if not line.startswith("packets "):
            raise Fail("example without a limit: %r" % line)
        equal(xdp_state()[1] is not None, True, "example attached")
        proc.send_signal(signal.SIGINT)
        proc.wait(TIMEOUT_S)
    finally:
        reap(proc)
    eventually(xdp_state, (NONE, None), "example interrupted")


def calls(target, count):
    equal(target.ask(count), "done %d" % count, "calls")


def entries(count):
    """Calls, and the sum of their arguments 1..count."""
    return [count, count * (count + 1) // 2]


def returns(count):
    """Returns, and the sum of their values 2 * argument + 1."""
    return [count, count * (count + 1) + count]


def test_uprobes_count_calls():
    one, two = Lines(TARGET), Lines(TARGET)
    pid = int(one.first)
    for program in ("on_entry", "on_entry_sleepable"):
        driver, everyone = Driver(), Driver()
        calls(one, 20)
        equal(driver.counts(), [0] * 6, "nothing counted before attachment")
        entry = driver.attach("uprobe", program, TARGET, WORK, 0, pid)
        exit_ = driver.attach("uretprobe", "on_return", TARGET, WORK, 0, pid)
        everyone.attach("uprobe", program, TARGET, WORK, 0, -1)
        everyone.attach("uretprobe", "on_return", TARGET, WORK, 0, -1)
        calls(one, 100)
        calls(two, 50)
        equal(driver.counts()[2:], entries(100) + returns(100), "one process")
        both = [a + b for a, b in zip(entries(100) + returns(100), entries(50) + returns(50))]
        equal(everyone.counts()[2:], both, "every process")
        driver.close(entry)
        calls(one, 10)
        ten = [a + b for a, b in zip(returns(100), returns(10))]
        equal(driver.counts()[2:], entries(100) + ten, "entry probe closed, return probe open")
        driver.close(exit_)
        calls(one, 10)
        equal(driver.counts()[2:], entries(100) + ten, "both closed")
        driver.end()
        everyone.end()
    one.end()
    two.end()


def libc_path():
    with open("/proc/self/maps", encoding="utf-8") as handle:
        for line in handle:
            if line.rstrip().endswith("/libc.so.6"):
                return line.split()[-1]
    raise Fail("no C library in this process")


def test_pid_zero_is_the_caller():
    driver, everyone = Driver(), Driver()
    libc = libc_path()
    driver.attach("uprobe", "on_entry", libc, "getppid", 0, 0)
    everyone.attach("uprobe", "on_entry", libc, "getppid", 0, -1)
    for _ in range(25):
        os.getppid()
    equal(driver.ask("call", 40), "ok", "own calls")
    equal(driver.counts()[2], 40, "only the calling process")
    if everyone.counts()[2] < 65:
        raise Fail("control saw %d calls, want at least 65" % everyone.counts()[2])
    print("ok control: %d calls" % everyone.counts()[2])
    driver.end()
    everyone.end()


def function_addresses():
    rows = (line.split() for line in run("nm", "--defined-only", TARGET).splitlines())
    return {row[2]: int(row[0], 16) for row in rows}


def file_offset(address):
    """Where an address of the target lies in the file, from its segments."""
    with open(TARGET, "rb") as handle:
        elf = handle.read()
    start, = struct.unpack_from("<Q", elf, 32)
    size, number = struct.unpack_from("<HH", elf, 54)
    for index in range(number):
        kind, _, offset, base, _, length = struct.unpack_from("<IIQQQQ", elf, start + index * size)
        if kind == 1 and base <= address < base + length:
            return address - base + offset
    raise Fail("address %#x is in no segment" % address)


def test_uprobe_offsets():
    address = function_addresses()
    distance = address[WORK] - address["lmb_target_idle"]
    if distance <= 0:
        raise Fail("functions are not in source order")
    driver, target = Driver(), Lines(TARGET)
    for function, offset, label in (
            ("lmb_target_idle", distance, "offset from another function"),
            ("-", file_offset(address[WORK]), "offset in the file")):
        before = driver.counts()[2]
        link = driver.attach("uprobe", "on_entry", TARGET, function, offset, int(target.first))
        calls(target, 9)
        equal(driver.counts()[2] - before, 9, label)
        driver.close(link)
    driver.end()
    target.end()


def test_uprobe_refusals():
    driver = Driver()
    driver.refused(("uprobe", "on_entry", TARGET, "lmb_absent", 0, -1), 2, -2,
                   "'lmb_absent'", "'%s'" % TARGET)
    driver.refused(("uprobe", "on_entry", STRIPPED, WORK, 0, -1), 2, -2,
                   "'%s'" % WORK, "'%s'" % STRIPPED, "stripped")
    driver.refused(("uprobe", "on_entry", "/lmb/absent", WORK, 0, -1), 2, -2,
                   "'%s'" % WORK, "'/lmb/absent' does not exist")
    gone = subprocess.Popen(["true"])
    gone.wait(TIMEOUT_S)
    driver.refused(("uprobe", "on_entry", TARGET, WORK, 0, gone.pid), 2, -3,
                   "process %d does not exist" % gone.pid)
    driver.end()


def test_uprobe_outlives_object_and_owner_exit():
    driver, target = Driver(), Lines(TARGET)
    link = driver.attach("uprobe", "on_entry", TARGET, WORK, 0, int(target.first))
    counts = driver.one_id("map", "counts")
    equal(driver.ask("release"), "ok", "views closed, object given up")
    calls(target, 12)
    equal(dumped_counts(counts)[2:4], entries(12), "link works without them")
    driver.close(link)
    eventually(lambda: bool(driver.made & owned_ids()), False, "last link frees the object")
    driver.end()

    driver = Driver()
    driver.attach("uprobe", "on_entry", TARGET, WORK, 0, -1)
    driver.proc.kill()
    driver.proc.wait(TIMEOUT_S)
    eventually(lambda: bool(driver.made & owned_ids()), False, "freed when the owner is killed")
    # The traced process goes on, and can end after its tracer.
    calls(target, 3)
    target.end()


def main():
    liveutil.require_privilege()
    for path in (OBJECT, TARGET, STRIPPED, DRIVER, EXAMPLE, EXAMPLE_OBJECT, MOJO_OBJECT,
                 liveutil.NATIVE_LIB):
        need_file(path)
    before = owned_ids()
    outside = os.stat("/proc/self/ns/net").st_ino
    os.unshare(os.CLONE_NEWNET)
    if os.stat("/proc/self/ns/net").st_ino == outside:
        raise Fail("still in the original network namespace")
    run("ip", "link", "set", "lo", "up")
    make_pair()
    tests = [value for name, value in globals().items() if name.startswith("test_")]
    try:
        for test in tests:
            print("== %s" % test.__name__)
            test()
    finally:
        for child in list(Lines.live):
            reap(child.proc)
    eventually(lambda: owned_ids() - before, set(), "no program or map left")
    print("kernel %s: %d tests passed" % (os.uname().release, len(tests)))


if __name__ == "__main__":
    sys.exit(liveutil.run_main(main))
