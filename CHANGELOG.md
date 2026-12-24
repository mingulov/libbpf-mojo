<!-- SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception -->
# Changelog

Releases use `vX.Y.Z` git tags. The 0.4.0 GitHub prerelease
contains a source archive plus checksums when published
(see [releasing](RELEASING.md)). Consumers
pin the exact version plus tarball hash.
Entries name user-visible changes only;
commit history has the rest.

## 0.4.0 source-only prerelease

Changes since v0.3.0.

- Attach XDP programs to a network interface with `attach_xdp`, in automatic,
  generic or native mode. Attach to user functions with `attach_uprobe` and
  `attach_uretprobe`. The links are detached when the process ends.
- List what an object contains with `Object.program_names()` and
  `Object.map_names()`, before or after loading.
- The generic C interface gains `lmb_object_attach_xdp_v1`,
  `lmb_object_attach_uprobe_v1`, `lmb_object_program_name_v1` and
  `lmb_object_map_name_v1`. Existing calls and structs are unchanged.
- Add an [XDP example](examples/xdp/README.md) that counts packets. A live
  test runs it with an object from clang and with one that
  [MojoBPF](https://github.com/mingulov/mojobpf) 1.1.0 built from Mojo.
- Remove the libbpf API inventory (`docs/api-coverage.json`) and its schema
  from the source tree. The library and both ABIs are unchanged.
- The packaged tracepoint runner accepts `LMB_TRIGGER_WAIT_S` for the time
  it waits for the trigger's ledger. The default stays 30 seconds.
- A Mojo `Object` keeps the end of a verifier log that exceeds
  `log_capacity`, where the reason for a refusal is, and `log_actual` is the
  full length. `ObjectOptions(log_keep_end=False)` restores the start. In C,
  the new object flag `LMB_OBJECT_LOG_KEEP_END` selects this; without it
  nothing changes.
- `LOG_ON_FAILURE` loads without a log first and asks for one only after a
  refusal. A valid program no longer fails because its log is too long.
- `lmb_last_error` returns a valid header when no error was recorded, so the
  same struct works for the next call.
- `lmb_poll` and `lmb_buffer_poll_v1` take records that are already in the
  ring before they wait. A record submitted without a wakeup used to cost
  the whole timeout.

## 0.3.0 source-only prerelease

Changes since v0.2.2. The earlier 0.2.3 candidate was never released.

### API and behavior

- Keep ABI major 1, the existing soname, layouts, signatures, discriminants
  and frame version. Add explicit entry and return kernel probes on the
  session and generic link APIs, with move-only Mojo ownership. This
  candidate has no live qualification for the new functionality.
- Detach links in reverse order, including implicit close. Preserve
  rollback on partial attachment and report the original signed error.
- Check the session ring name and type before native load. A missing map
  now reports `BRIDGE/-ENOENT`; a non-ring map reports `BRIDGE/-EINVAL`.
  These failures leave the session unloaded and retryable.
- Preserve a kernel `-ENOSPC` from `Session.map_read` as a typed error
  instead of returning an empty value. A short destination still reports
  the required size.
- Copy each validated frame payload into owned storage in one operation.
  The source buffer can still be reused immediately. Try the
  [offline replay](examples/replay.mojo) without loading anything.
- Limit each ELF input to 16 MiB and each generic object to 4,096 programs.
  With otherwise valid inputs, exceeding either limit reports POSIX
  `-ENOMEM` even if memory is available.
- Align top-level imports and diagnostics, refuse privileged environment
  overrides by default, and treat a null close cell as a successful no-op.
- Refuse `LMB_NATIVE_LIB` with `EPERM` by default when the process gained
  privilege through file capabilities or a setgid group, not only when it
  runs as root or setuid. Such callers pass an explicit library path.

### Source delivery and support

- The source-only asset contains the native bridge source, Mojo modules,
  lockfiles, licenses, tests, and examples, including an independently
  reproducible real ELF fixture for `tools/inspect`. Obtain Mojo from
  Modular; no SDK, shared library, collector executable, or wheel ships.
- `tools/build --bridge` uses distro host tools and one selected compiler.
  `tools/inspect` opens a real object without kernel load or attach. Source
  compatibility is checked on Ubuntu and Fedora, including Git-free
  archives.
- Replace automatic binary publication with owner-approved, attested
  source promotion in GitHub CI. Local runtime
  packaging, provenance, notices and its read-only CI rehearsal are
  retained but are not the release asset.

- Resolve the packaged demo's libraries relative to the installed bundle
  and remove checkout-specific debug prefixes. Include the locked zlib
  text and exact GCC source and recipe references in the notices.
- Keep qualification evidence in self-contained receipts. Verify the
  source revision, reviewed API mappings and prior release tags. Reject
  empty native suites. Manual validation does not attest or publish.
- The [support policy](docs/policy.md) specifies Linux 6.0 with BTF as
  the live floor. This is not a new kernel support result. Check the
  [evidence limits](docs/support.md) before relying on live behavior.
- Consumers who pin the archive must update both version and digest
  after release. The v0.2.2 binary does not contain these changes.

## v0.2.2 -- 2026-10-30

Pinned toolchain moves to pixi 0.83.0 and
Mojo 1.2.0.

## v0.2.1 -- 2026-10-21

Generic live surfaces (retained map deletion
and key iteration, ring-adapter conformance
with buffer stats snapshot, log-buffer fix),
source-bound libbpf API inventory with
coverage contract, verified executable build
inputs, and the tag-triggered release
pipeline.

## v0.2.0 -- 2026-10-12

Second release: ABI v1 session surface
(object loading, explicit attachment,
bounded event batches, map access, errors,
owned cleanup).
