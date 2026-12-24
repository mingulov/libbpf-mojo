# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Explicit attachment to tracepoints, kernel and user functions and network
interfaces, with move-only native link ownership."""
from std.memory import ArcPointer
from libbpf_mojo._ffi import (
    ATTACH_FAMILY_TRACEPOINT, ATTACH_FAMILY_KPROBE, ATTACH_FAMILY_KRETPROBE, AttachOptionsV1, GenericLib, GenericSpanV1,
    GENERIC_OP_ATTACH, GENERIC_OP_LINK_CLOSE, GENERIC_OP_VIEW_CHECK, GENERIC_DOMAIN_BRIDGE, UprobeOptionsV1, XDP_MODE_AUTO, XdpOptionsV1, interface_index,
)
from libbpf_mojo.error import LmbError, EINVAL
from libbpf_mojo.object import ProgramView, capture_generic_error


def _span(text: String) -> GenericSpanV1:
    """Address the bytes of a string that outlives the native call."""
    var bytes = text.as_bytes()
    return GenericSpanV1(UInt64(bytes.unsafe_ptr()), UInt64(len(bytes)))


struct Link(Movable):
    """One link and its originating dynamic library; never duplicable."""
    var _lib: ArcPointer[GenericLib]
    var _handle: UInt64

    def __init__(
        out self, mut program: ProgramView, category: String, event: String,
        flags: UInt32 = 0, *, family: UInt32 = ATTACH_FAMILY_TRACEPOINT,
    ) raises LmbError:
        var rc = program._lib[].object_generation_check(program._handle, program._generation)
        if rc != 0:
            raise capture_generic_error(program._lib[], GENERIC_OP_VIEW_CHECK, rc)
        program._lib[].require_link()
        var name = program._name.as_bytes()
        var category_bytes = category.as_bytes()
        var event_bytes = event.as_bytes()
        var options = AttachOptionsV1(
            1, 72, GenericSpanV1(UInt64(name.unsafe_ptr()), UInt64(len(name))),
            family, flags,
            GenericSpanV1(UInt64(category_bytes.unsafe_ptr()), UInt64(len(category_bytes))),
            GenericSpanV1(UInt64(event_bytes.unsafe_ptr()), UInt64(len(event_bytes))), 0,
        )
        var handle = UInt64(0)
        rc = program._lib[].object_attach(program._handle, Pointer(to=options), Pointer(to=handle))
        if rc != 0:
            raise capture_generic_error(program._lib[], GENERIC_OP_ATTACH, rc)
        self._lib = program._lib.copy()
        self._handle = handle

    def __init__(
        out self, mut program: ProgramView, *, ifindex: UInt32, mode: UInt32,
    ) raises LmbError:
        """Attach an XDP program to the interface with this index."""
        var rc = program._lib[].object_generation_check(program._handle, program._generation)
        if rc != 0:
            raise capture_generic_error(program._lib[], GENERIC_OP_VIEW_CHECK, rc)
        program._lib[].require_link("lmb_object_attach_xdp_v1")
        var options = XdpOptionsV1(1, 32, _span(program._name), ifindex, mode)
        var handle = UInt64(0)
        rc = program._lib[].object_attach_xdp(program._handle, Pointer(to=options), Pointer(to=handle))
        if rc != 0:
            raise capture_generic_error(program._lib[], GENERIC_OP_ATTACH, rc)
        self._lib = program._lib.copy()
        self._handle = handle

    def __init__(
        out self, mut program: ProgramView, *, binary: String, function: String,
        offset: UInt64, pid: Int32, retprobe: Bool,
    ) raises LmbError:
        """Attach a user probe to a function of a binary."""
        var rc = program._lib[].object_generation_check(program._handle, program._generation)
        if rc != 0:
            raise capture_generic_error(program._lib[], GENERIC_OP_VIEW_CHECK, rc)
        program._lib[].require_link("lmb_object_attach_uprobe_v1")
        var options = UprobeOptionsV1(
            1, 72, _span(program._name), _span(binary), _span(function),
            offset, pid, UInt32(1 if retprobe else 0),
        )
        var handle = UInt64(0)
        rc = program._lib[].object_attach_uprobe(program._handle, Pointer(to=options), Pointer(to=handle))
        if rc != 0:
            raise capture_generic_error(program._lib[], GENERIC_OP_ATTACH, rc)
        self._lib = program._lib.copy()
        self._handle = handle

    def __init__(out self, *, deinit move: Self):
        self._lib = move._lib^
        self._handle = move._handle

    def __deinit__(deinit self):
        if self._handle != 0:
            var handle = self._handle
            try:
                _ = self._lib[].close_link(Pointer(to=handle))
            except e:
                # Destructors cannot raise. A teardown failure stays in
                # the native last-error record; only the observation here
                # is dropped.
                pass

    def is_closed(self) -> Bool:
        return self._handle == 0

    def close(mut self) raises LmbError:
        """Expose teardown failure while retaining the native null result."""
        if self._handle == 0:
            return
        var handle = self._handle
        var rc = self._lib[].close_link(Pointer(to=handle))
        if rc != 0:
            var error = capture_generic_error(self._lib[], GENERIC_OP_LINK_CLOSE, rc)
            self._handle = handle
            raise error^
        self._handle = handle


def attach_tracepoint(
    mut program: ProgramView, category: String, event: String,
    flags: UInt32 = 0,
) raises LmbError -> Link:
    """Attach one explicit site; loading remains the caller's operation."""
    return Link(program, category, event, flags)


def attach_kprobe(mut program: ProgramView, symbol: String) raises LmbError -> Link:
    """Attach one entry probe; symbol resolution and permission remain native."""
    return Link(program, symbol, "", family=ATTACH_FAMILY_KPROBE)


def attach_kretprobe(mut program: ProgramView, symbol: String) raises LmbError -> Link:
    """Attach one return probe; the link retains its object and library."""
    return Link(program, symbol, "", family=ATTACH_FAMILY_KRETPROBE)


def attach_xdp(
    mut program: ProgramView, interface: String, mode: UInt32 = XDP_MODE_AUTO
) raises LmbError -> Link:
    """Run an XDP program on every packet a network interface receives.

    The name is looked up in the caller's network namespace. The program is
    detached when the link closes or the process ends. An interface holds
    one program: a second attachment is refused and the first one stays.
    """
    return Link(program, ifindex=interface_index(interface), mode=mode)


def attach_uprobe(
    mut program: ProgramView, binary: String, function: String,
    offset: UInt64 = 0, pid: Int32 = -1,
) raises LmbError -> Link:
    """Run a program when a function of a binary is entered.

    ``offset`` is added to the function; with an empty function it is an
    offset in the file. ``pid`` is -1 for every process, 0 for the calling
    process, or a process ID.
    """
    return Link(program, binary=binary, function=function, offset=offset,
                pid=pid, retprobe=False)


def attach_uretprobe(
    mut program: ProgramView, binary: String, function: String,
    offset: UInt64 = 0, pid: Int32 = -1,
) raises LmbError -> Link:
    """Run a program when a function of a binary returns.

    With a function name, ``offset`` must be 0. With an empty name, it must be
    the file offset of the start of a function: this cannot be checked, and
    another place can crash the traced process.
    """
    return Link(program, binary=binary, function=function, offset=offset,
                pid=pid, retprobe=True)


@fieldwise_init
struct AttachmentCapability(Copyable):
    """Declarative library eligibility, never an observation of this kernel."""
    var minimum_kernel: String
    var requires_btf: Bool
    var requires_symbol: Bool
    var qualification: String


def attachment_capability(kind: UInt32) raises LmbError -> AttachmentCapability:
    """Session kinds 1..4; generic family 2 remains reserved."""
    if kind < 1 or kind > 4:
        raise LmbError(GENERIC_OP_ATTACH, GENERIC_DOMAIN_BRIDGE, EINVAL, "unknown attachment capability")
    return AttachmentCapability("6.0", True, kind != 1, "unqualified")
