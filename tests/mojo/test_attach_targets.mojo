# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""XDP and user probe links, and name listing, over the guarded bridge.

The object and the library are real; the test library replaces the two calls
that would reach the kernel and reports what they were asked to do.
"""
from std.os import getenv
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_true

from libbpf_mojo import XDP_MODE_GENERIC, XDP_MODE_NATIVE
from libbpf_mojo.error import ENODEV, LmbError
from libbpf_mojo.link import Link, attach_uprobe, attach_uretprobe, attach_xdp
from libbpf_mojo.object import Object, ProgramView

def opened(library: String = "LMB_EVENTS_TESTFAKE_LIB") raises -> Object:
    var data = Path(getenv("LMB_ATTACH_FIXTURE")).read_bytes()
    return Object.open_with_lib(Span(data), getenv(library))


def loaded() raises -> Object:
    var object = opened()
    var reset = object._lib[]._handle.get_function[NoneType]("lmb_events_reset")
    reset()
    object.load()
    return object^


def query(mut program: ProgramView, number: UInt32) raises -> UInt64:
    var control = program._lib[]._handle.get_function[UInt64]("lmb_events_call_count")
    return control(number)


def link_query(link: Link, number: UInt32) raises -> UInt64:
    var control = link._lib[]._handle.get_function[UInt64]("lmb_events_call_count")
    return control(number)


def check(error: LmbError, domain: UInt32, code: Int32, part: String) raises:
    assert_equal(error.operation, UInt32(10))
    assert_equal(error.domain, domain)
    assert_equal(error.code, code)
    assert_true(part in error.message, error.message)


def test_names_before_and_after_load() raises:
    var programs = [
        "count_frames", "other_frames", "on_cpumap", "on_entry",
        "on_entry_sleepable", "on_return", "on_multi", "on_kprobe",
    ]
    var object = opened()
    for is_loaded in [False, True]:
        if is_loaded:
            object.load()
        var names = object.program_names()
        assert_equal(len(names), len(programs))
        for i in range(len(programs)):
            assert_equal(names[i], programs[i])
            var view = object.program(names[i])
            view.close()
        var maps = object.map_names()
        assert_equal(len(maps), 2)
        assert_equal(maps[0], "counts")
        assert_equal(maps[1], "spare")
    object.close()
    var refused = False
    try:
        _ = object.program_names()
    except error:
        refused = True
        assert_equal(error.operation, UInt32(21))
        assert_equal(error.code, Int32(-22))
    assert_true(refused)


def test_name_storage_is_never_overrun() raises:
    var object = opened()
    var text = List[UInt8](length=16, fill=UInt8(0xA5))
    var storage = Span(text)
    var needed = UInt64(0)
    var rc = object._lib[].object_name(
        "lmb_object_program_name_v1", 21, object._handle, 0,
        storage.unsafe_ptr(), 11, Pointer(to=needed),
    )
    assert_equal(rc, Int32(-28))
    assert_equal(needed, UInt64(12))
    assert_equal(text[0], UInt8(0xA5))


def scoped_xdp() raises -> Link:
    var object = loaded()
    var program = object.program("count_frames")
    return attach_xdp(program, "lo")


def test_xdp_link_outlives_object_and_view() raises:
    var link = scoped_xdp()
    assert_equal(link_query(link, 8), UInt64(0))
    assert_equal(link_query(link, 23), UInt64(1))
    var moved = link^
    moved.close()
    assert_true(moved.is_closed())
    assert_equal(link_query(moved, 23), UInt64(0))
    assert_equal(link_query(moved, 8), UInt64(1))
    moved.close()
    assert_equal(link_query(moved, 2), UInt64(1))
    assert_equal(link_query(moved, 19), UInt64(0))


def test_xdp_modes_and_interface() raises:
    var object = loaded()
    var program = object.program("count_frames")
    var index = Int(Path("/sys/class/net/lo/ifindex").read_text().strip())
    var link = attach_xdp(program, "lo")
    assert_equal(query(program, 30), UInt64(index))
    assert_equal(query(program, 31), UInt64(0))
    link.close()
    link = attach_xdp(program, "lo", XDP_MODE_GENERIC)
    assert_equal(query(program, 31), UInt64(2))
    link.close()
    link = attach_xdp(program, "lo", mode=XDP_MODE_NATIVE)
    assert_equal(query(program, 31), UInt64(4))
    link.close()


def test_xdp_refusals() raises:
    var object = loaded()
    var program = object.program("count_frames")
    var refusals = 0
    for name in ["lmb-none0", "a name longer than any interface", "", "lo\0x"]:
        try:
            var link = attach_xdp(program, name)
            _ = link^
        except error:
            refusals += 1
            check(error, 1, ENODEV, "unknown network interface '")
            if name == "lmb-none0":
                assert_true("'lmb-none0'" in error.message)
    assert_equal(refusals, 4)
    try:
        var link = attach_xdp(program, "lo", 3)
        _ = link^
    except error:
        refusals += 1
        check(error, 4, -22, "mode")
    var probe = object.program("on_entry")
    try:
        var link = attach_xdp(probe, "lo")
        _ = link^
    except error:
        refusals += 1
        check(error, 4, -95, "XDP")
    assert_equal(refusals, 6)
    assert_equal(query(program, 1), UInt64(0))
    var scenario = object._lib[]._handle.get_function[NoneType]("lmb_events_scenario")
    scenario(UInt32(7))
    try:
        var link = attach_xdp(program, "lo")
        _ = link^
    except error:
        refusals += 1
        check(error, 3, -5, "interface index")
    assert_equal(refusals, 7)
    assert_equal(query(program, 23), UInt64(0))
    assert_equal(query(program, 19), UInt64(0))


def scoped_uprobe(retprobe: Bool) raises -> Link:
    var object = loaded()
    var program = object.program("on_return" if retprobe else "on_entry")
    if retprobe:
        return attach_uretprobe(program, "/any/binary", "lmb_target_work")
    return attach_uprobe(program, "/any/binary", "lmb_target_work")


def test_uprobe_link_outlives_object_and_view() raises:
    for retprobe in [False, True]:
        var link = scoped_uprobe(retprobe)
        assert_equal(link_query(link, 8), UInt64(0))
        assert_equal(link_query(link, 23), UInt64(1))
        assert_equal(link_query(link, 32), UInt64(0))
        assert_equal(link_query(link, 33), UInt64(0xFFFFFFFFFFFFFFFF))
        assert_equal(link_query(link, 34), UInt64(1 if retprobe else 0))
        link.close()
        assert_equal(link_query(link, 8), UInt64(1))
        assert_equal(link_query(link, 19), UInt64(0))


def test_uprobe_arguments_and_refusals() raises:
    var object = loaded()
    var program = object.program("on_entry")
    var link = attach_uprobe(program, "/any/binary", "lmb_target_work", offset=4, pid=0)
    assert_equal(query(program, 32), UInt64(4))
    assert_equal(query(program, 33), UInt64(0))
    link.close()
    var calls = query(program, 1)
    var refusals = 0
    try:
        var bad = attach_uprobe(program, "/any/binary", "")
        _ = bad^
    except error:
        refusals += 1
        check(error, 4, -22, "function or an offset")
    try:
        var bad = attach_uprobe(program, "/any/binary", "lmb_target_work", pid=-2)
        _ = bad^
    except error:
        refusals += 1
        check(error, 4, -22, "pid")
    try:
        var bad = attach_uretprobe(program, "/any/binary", "lmb_target_work")
        _ = bad^
    except error:
        refusals += 1
        check(error, 4, -95, "user probe kind")
    try:
        var bad = attach_uretprobe(program, "/any/binary", "lmb_target_work", offset=4)
        _ = bad^
    except error:
        refusals += 1
        check(error, 4, -22, "must sit at the start of the function")
    assert_equal(query(program, 1), calls)
    var target = getenv("LMB_UPROBE_TARGET")
    for binary in [target, target + "_stripped"]:
        try:
            var bad = attach_uprobe(program, binary, "lmb_absent")
            _ = bad^
        except error:
            refusals += 1
            check(error, 2, -2, "'lmb_absent'")
            assert_true("'" + binary + "'" in error.message, error.message)
    assert_equal(refusals, 6)
    assert_equal(query(program, 19), UInt64(0))


def test_older_library_is_refused_before_attachment() raises:
    var object = opened("LMB_EVENTS_NO_EVENTS_LIB")
    object.load()
    var program = object.program("count_frames")
    var refusals = 0
    try:
        var link = attach_xdp(program, "lo")
        _ = link^
    except error:
        refusals += 1
        check(error, 4, -38, "lmb_object_attach_xdp_v1")
    try:
        var link = attach_uprobe(program, "/any/binary", "lmb_target_work")
        _ = link^
    except error:
        refusals += 1
        check(error, 4, -38, "lmb_object_attach_uprobe_v1")
    try:
        _ = object.map_names()
    except error:
        refusals += 1
        assert_equal(error.operation, UInt32(22))
        assert_equal(error.code, Int32(-38))
    assert_equal(refusals, 3)


def main() raises:
    TestSuite.discover_tests[__functions_in_module()]().run()
    print("NOT_RUN attach_targets.kernel-attachment: host adaptation and ownership only")
