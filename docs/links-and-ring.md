<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Explicit links and ring consumers

Import `Link` and the attach functions from `libbpf_mojo.link`, and
`Buffer`, `BufferPollResult` and `open_ring` from `libbpf_mojo.buffer`.
Both owners are movable and cannot be copied. Module imports do not load
a native library. Their native contract is [generic ABI v1](generic-abi-v1.md).

```mojo
def attach_tracepoint(
    mut program: ProgramView, category: String, event: String,
    flags: UInt32 = 0,
) raises LmbError -> Link

def open_ring(
    mut ring: MapView, max_raw_bytes: UInt32 = 4096,
    stage_slots: UInt32 = 1, flags: UInt32 = 0,
) raises LmbError -> Buffer

# Both owners:
def close(mut self) raises LmbError
def is_closed(self) -> Bool

# Buffer:
def poll(
    mut self, dst: Span[mut=True, UInt8, _], timeout_ms: Int32 = 0,
) -> BufferPollResult
def stats(mut self) raises LmbError -> BufferStats
```

Open an `Object` from caller-owned ELF bytes, configure it before loading,
then call `load()` explicitly. Create the program/map view from that object
and pass it to the factory. Each factory checks the view's configuration
generation before acquisition, then uses that view's original native library,
object handle and copied name. Loading does not attach. A tracepoint request
requires a tracepoint program and explicit category/event names. The
[probe interfaces](#typed-kernel-probes) take an explicit symbol instead.
[XDP and user probes](#xdp-and-user-probes) have their own functions.
Flags must be zero. A ring requires a RINGBUF map, a maximum record size
of 1..4096 bytes and exactly one staging slot.

Each native child retains its parent. The Mojo owner shares the originating
dynamic library until native teardown finishes. Moving or releasing the
parent and closing the original view preserves a surviving child. Explicit
parent close reports BUSY while any child/view remains. The final native
reference destroys the parsed object once. Explicit link close preserves a
signed libbpf teardown error even when that call clears the handle. A destructor
performs best-effort cleanup; use explicit close to observe errors. Repeated
close on the Mojo owner does not destroy a resource twice. Close does not
depend on a generation check. A closed buffer rejects polling before accessing
its retired parent.

`BufferPollResult` is copyable and contains `kind: UInt32`, `used: UInt64`,
`needed: UInt64` and an owned `error: LmbError`. Inspect it with `is_frame()`,
`is_empty()`, `is_short()` and `is_error()`. Poll borrows the mutable destination
for one synchronous call; it never resizes it, retries, or retains its span.
The native reader copies callback data into its owned staging slot.

A poll takes records that are already in the ring before it waits. This
includes records submitted with `BPF_RB_NO_WAKEUP`, for which the kernel
sends no event. Such a record that arrives during a wait does not end it;
the next poll returns it.

Each successful poll returns at most one complete frame. A 16-byte payload
requires 24 bytes: capacity 23 reports `is_short()`, `used=0`, `needed=24`,
with the copied BRIDGE/-ENOSPC diagnostic and every destination byte preserved.
Repeated short calls retain that record; capacity 24 delivers it exactly once.
Consumers can assemble a prefix through successive destination spans. Earlier
successful frames survive a later short call. The existing `decode_frame`
accepts a checked u32 frame length (the maximum frame is 4104 bytes) and returns
an owned payload copy. Empty success may include reaching the bounded malformed
skip limit. It does not assert that the ring had no malformed records.

EINTR remains a POSIX error with no automatic retry. A LIBBPF error whose numeric
code equals ENOSPC is an error outcome. Only BUFFER_POLL/BRIDGE/-ENOSPC with a
valid required length is short. Diagnostics are copied immediately on the same
calling thread; inspecting a retained result after another successful operation
preserves its signed code, domain, operation and message.

`Buffer.stats()` snapshots the consumer's `received`, `delivered`,
`staged`, `malformed` and `dropped` counters as a copyable
`BufferStats` without consuming a record; the conservation
identity holds after every call. The snapshot disturbs no staged
record, stays available under a BUSY parent and after parent
release, and carries no latched error. A closed buffer raises
BUFFER_STATS/BRIDGE/-EINVAL before touching its retired parent.

New symbols remain optional. Link creation preflights attach and link-close;
ring creation preflights open, poll and close. Stats resolves only when
called: older buffer libraries refuse the snapshot with
BUFFER_STATS/BRIDGE/-ENOSYS while creation keeps working. Missing teardown
support refuses before acquisition with ATTACH or BUFFER_OPEN, BRIDGE/-ENOSYS.
Existing object and Session consumers continue to require only their original
symbol slices.
No arbitrary Mojo callback crosses the native boundary. One calling thread
owns each handle; broader concurrency remains unqualified.

The standalone runtime tarball includes both modules and this guide. Compile
with the pinned Mojo compiler and `-I <package>/mojo`, then use the bundled
runtime library closure and `LMB_NATIVE_LIB=<package>/lib/libbpf_mojo.so.1`.
The installed-consumer test compiles the current Mojo consumer set and a C header consumer
outside the source tree, removes source imports, and executes after relocation
with an empty executable search path. `LMB_PACKAGE_CONSUMER_OUT` optionally
retains each attempt's binaries, input identities, argv/environment and logs.

The product-library host cases prove imports, ownership and load-gated refusals.
Separately selected `--host-test` consumers use an explicitly supplied external
test library and fixture (`LMB_PACKAGE_EVENTS_TEST_LIB` and
`LMB_PACKAGE_EVENTS_FIXTURE`). They exercise successful ownership and the actual
pinned reader over controlled mappings. The test library is absent from runtime
packages. These host controls do not qualify successful kernel loading,
attachment, event production, target cleanup, multithreaded/weak-memory behavior
or performance. See the [support envelope](support.md) for the live bridge
floor and the stricter minimum for the packaged demo.

## XDP and user probes

```mojo
def attach_xdp(
    mut program: ProgramView, interface: String,
    mode: UInt32 = XDP_MODE_AUTO,
) raises LmbError -> Link

def attach_uprobe(
    mut program: ProgramView, binary: String, function: String,
    offset: UInt64 = 0, pid: Int32 = -1,
) raises LmbError -> Link

# attach_uretprobe takes the same arguments as attach_uprobe.

# Object, before or after load:
def program_names(mut self) raises LmbError -> List[String]
def map_names(mut self) raises LmbError -> List[String]
```

```mojo
var object = Object.open_with_lib(Span(elf), "/opt/libbpf-mojo/lib/libbpf_mojo.so.1")
object.load()
var program = object.program("count_packets")
var link = attach_xdp(program, "eth0")
```

`attach_xdp` looks the interface up by name in the caller's network namespace
and names it in the error when it does not exist. `XDP_MODE_AUTO` lets the
kernel choose; `XDP_MODE_GENERIC` and `XDP_MODE_NATIVE`, from `libbpf_mojo`,
require the generic path or driver support. An interface holds one program. A
second attachment is refused, whoever made the first, and the first keeps
running. The program is detached when the link closes or the process ends, even
by a signal. If the interface disappears first, closing still succeeds. The
[XDP example](../examples/xdp/README.md) is a complete program.

`attach_uprobe` runs a program when a function is entered, `attach_uretprobe`
when it returns. The program's ELF section must be `uprobe` or `uretprobe`, or
the sleepable form with `.s`. Use an absolute path for the binary: libbpf
searches the usual directories for a name without a slash. The function must be
in a symbol table of the binary. For a stripped binary pass an empty name and
the offset in the file. Otherwise `offset` is added to the function. A return
probe must sit at the start of a function, so with a function name its `offset`
must be 0. With an empty name the place cannot be checked: a file offset that is
not the start of a function can crash the traced process. `pid` is -1 for every process, 0 for the calling process, or a process
ID. Errors name both the function and the binary.

These links follow the ownership rules above: they stay valid after the view
and the object are closed or released. The functions need a library that has
them; an older one is refused with `-ENOSYS` before anything is attached.

## Typed kernel probes

`attach_kprobe(program, symbol)` and `attach_kretprobe(program, symbol)` return the
same move-only Link as `attach_tracepoint`. Each retains its native object and
shared library across parent/view release. Explicit close reports destruction
failure while consuming the native link; deterministic destruction retires it
without raising. Existing tracepoint constructor calls remain compatible.

For ordered sessions use `AttachSpec.kprobe(program, symbol)` and
`AttachSpec.kretprobe(program, symbol)` in the desired attach order. Session
attach rolls back all newly created links on failure; detach/close destroys them
in reverse order and reports the first destruction error after retiring all links.
Independent Link values close in caller order. Link removal proves resource
cleanup only; applications must establish their own entry/exit window closure.

`attachment_capability(kind)` returns a typed minimum-kernel/BTF/symbol requirement
record and the candidate's unqualified status. It performs no host operation.
The metadata uses session kind numbers, including tracing kind 2; generic family
2 remains reserved. See [support](support.md) for full requirements and limits.
