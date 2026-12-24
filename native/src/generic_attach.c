/* SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception */
#include <errno.h>
#include <limits.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "generic_internal.h"
#include "internal.h"

static int32_t fail(uint32_t op, uint32_t domain, int32_t code, const char *text) {
    lmb_generic_record(op, domain, code, text); return code;
}
static int text_valid(struct lmb_span_v1 span) {
    if (span.len > 256 || !lmb_generic_check_span(span.ptr, span.len)) return 0;
    struct lmb_bytes_v1 bytes = {span.ptr, (uint32_t)span.len, 0};
    return lmb_check_bytes(&bytes, 256, 1);
}
static void text_copy(char dst[257], struct lmb_span_v1 span) {
    memcpy(dst, span.ptr, (size_t)span.len); dst[span.len] = 0;
}

/* A link owner without its native link: holds one object reference. */
static int32_t new_child(struct lmb_object *object, struct lmb_link **out) {
    const uint32_t op = LMB_GENERIC_OP_ATTACH;
    struct lmb_link *child = calloc(1, sizeof(*child));
    if (!child) return fail(op, LMB_GENERIC_DOMAIN_POSIX, -ENOMEM, "link allocation failed");
    int32_t code = lmb_object_ref_v1(object);
    if (code) { free(child); return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, code, "link owner reference failed"); }
    child->parent = object; child->fd = -1;
    *out = child; return 0;
}
static void drop_child(struct lmb_link *child) {
    lmb_object_unref_v1(child->parent); free(child);
}

int32_t lmb_object_attach_v1(struct lmb_object *object,
        const struct lmb_attach_options_v1 *opts, struct lmb_link **out) {
    const uint32_t op = LMB_GENERIC_OP_ATTACH;
    char name[257], category[257], event[257];
    if (!out || !lmb_generic_check_span(out, sizeof(*out)))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid link output");
    *out = NULL;
    if (!opts || !lmb_generic_check_span(opts, sizeof(*opts)) ||
        !lmb_check_header(opts->abi_version, opts->struct_size, sizeof(*opts)))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid attach options header");
    int probe = opts->family == LMB_ATTACH_FAMILY_KPROBE || opts->family == LMB_ATTACH_FAMILY_KRETPROBE;
    if (!text_valid(opts->program) || !text_valid(opts->target_a) ||
        (probe ? opts->target_b.len != 0 || !lmb_probe_symbol_ok(opts->target_a.ptr, opts->target_a.len) :
                 !text_valid(opts->target_b)) ||
        (!probe && opts->family != LMB_ATTACH_FAMILY_TRACEPOINT) || opts->flags || opts->_reserved)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid attach names, family or flags");
    if (lmb_generic_ranges_overlap(out, sizeof(*out), opts, sizeof(*opts)) ||
        lmb_generic_ranges_overlap(out, sizeof(*out), opts->program.ptr, opts->program.len) ||
        lmb_generic_ranges_overlap(out, sizeof(*out), opts->target_a.ptr, opts->target_a.len) ||
        lmb_generic_ranges_overlap(out, sizeof(*out), opts->target_b.ptr, opts->target_b.len))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "link output aliases attach input");
    if (!lmb_object_need_loaded(object, op)) return -EINVAL;
    text_copy(name, opts->program); text_copy(category, opts->target_a);
    if (!probe) text_copy(event, opts->target_b);
    struct bpf_program *program = bpf_object__find_program_by_name(object->obj, name);
    if (!program) return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -ENOENT, "program not found");
    if (probe ? !lmb_probe_program_ok(program, opts->family == LMB_ATTACH_FAMILY_KRETPROBE) :
        bpf_program__type(program) != BPF_PROG_TYPE_TRACEPOINT)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EOPNOTSUPP, probe ? "program is not the requested probe kind" : "program is not a tracepoint");
    if (bpf_program__fd(program) < 0)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, probe ? "probe has no loaded FD" : "tracepoint has no loaded FD");
    struct lmb_link *child;
    int32_t code = new_child(object, &child);
    if (code) return code;
    child->link = probe ? bpf_program__attach_kprobe(program,
        opts->family == LMB_ATTACH_FAMILY_KRETPROBE, category) :
        bpf_program__attach_tracepoint(program, category, event);
    code = (int32_t)libbpf_get_error(child->link);
    if (code) {
        drop_child(child);
        return fail(op, LMB_GENERIC_DOMAIN_LIBBPF, code, probe ? "probe attachment failed" : "tracepoint attachment failed");
    }
    *out = child; lmb_generic_clear(); return 0;
}

/* Find the named program in a loaded object, or record why not. */
static struct bpf_program *loaded_program(struct lmb_object *object,
        struct lmb_span_v1 name, int32_t *code) {
    const uint32_t op = LMB_GENERIC_OP_ATTACH;
    char text[257];
    *code = -EINVAL;
    if (!lmb_object_need_loaded(object, op)) return NULL;
    text_copy(text, name);
    struct bpf_program *program = bpf_object__find_program_by_name(object->obj, text);
    if (!program) {
        *code = fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -ENOENT, "program not found");
        return NULL;
    }
    *code = 0;
    return program;
}

int32_t lmb_object_attach_xdp_v1(struct lmb_object *object,
        const struct lmb_xdp_options_v1 *opts, struct lmb_link **out) {
    const uint32_t op = LMB_GENERIC_OP_ATTACH;
    static const uint32_t mode_flags[] = {
        [LMB_XDP_MODE_AUTO] = 0,
        [LMB_XDP_MODE_GENERIC] = XDP_FLAGS_SKB_MODE,
        [LMB_XDP_MODE_NATIVE] = XDP_FLAGS_DRV_MODE,
    };
    if (!out || !lmb_generic_check_span(out, sizeof(*out)))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid link output");
    *out = NULL;
    if (!opts || !lmb_generic_check_span(opts, sizeof(*opts)) ||
        !lmb_check_header(opts->abi_version, opts->struct_size, sizeof(*opts)))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid XDP options header");
    if (!text_valid(opts->program))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid XDP program name");
    if (opts->mode > LMB_XDP_MODE_NATIVE)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "unknown XDP mode");
    if (!opts->ifindex || opts->ifindex > INT_MAX)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid interface index");
    if (lmb_generic_ranges_overlap(out, sizeof(*out), opts, sizeof(*opts)) ||
        lmb_generic_ranges_overlap(out, sizeof(*out), opts->program.ptr, opts->program.len))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "link output aliases XDP input");
    int32_t code;
    struct bpf_program *program = loaded_program(object, opts->program, &code);
    if (!program) return code;
    /* Programs for a CPU or device map share the type but not the hook. */
    if (bpf_program__type(program) != BPF_PROG_TYPE_XDP ||
        bpf_program__expected_attach_type(program) != BPF_XDP)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EOPNOTSUPP, "program is not an interface XDP program");
    if (bpf_program__fd(program) < 0)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "XDP program has no loaded FD");
    struct lmb_link *child;
    code = new_child(object, &child);
    if (code) return code;
    /* bpf_program__attach_xdp makes the same call but takes no mode, and
     * no public function wraps a link FD, so the child owns the FD. */
    uint32_t ifindex = opts->ifindex;
    struct bpf_link_create_opts native = {.sz = sizeof(native), .flags = mode_flags[opts->mode]};
    child->fd = bpf_link_create(bpf_program__fd(program), (int)ifindex, BPF_XDP, &native);
    if (child->fd < 0) {
        char text[160];
        const char *reason = "";
        code = child->fd;
        if (code == -EBUSY || code == -EEXIST) reason = ": another XDP program holds it";
        else if (code == -EOPNOTSUPP) reason = ": it does not support this XDP mode";
        else if (code == -EINVAL) reason = ": check that the interface exists";
        snprintf(text, sizeof(text), "cannot attach XDP to interface index %u%s", ifindex, reason);
        drop_child(child);
        return fail(op, LMB_GENERIC_DOMAIN_KERNEL, code, text);
    }
    *out = child; lmb_generic_clear(); return 0;
}

/* The program must be written for a single entry or return probe. Its ELF
 * section says which: uprobe or uretprobe, optionally sleepable (.s). */
static int uprobe_program_ok(const struct bpf_program *program, uint32_t retprobe) {
    const char *section = bpf_program__section_name(program);
    const char *prefix = retprobe ? "uretprobe" : "uprobe";
    size_t n = strlen(prefix);
    if (bpf_program__type(program) != BPF_PROG_TYPE_KPROBE || !section ||
        strncmp(section, prefix, n)) return 0;
    if (!strncmp(section + n, ".s", 2)) n += 2;
    return section[n] == 0 || section[n] == '/';
}

/* Name the function and the binary, whatever went wrong. The record holds
 * 1023 bytes, so a very long path keeps only its end. */
static int32_t uprobe_failed(int32_t code, const char *binary, const char *function,
        uint64_t offset, int32_t pid) {
    char text[LMB_GENERIC_ERROR_MSG_CAP], place[320], process[48] = "";
    size_t length = strlen(binary);
    const char *more = length > 500 ? "..." : "";
    const char *path = length > 500 ? binary + length - 500 : binary;
    if (function[0]) snprintf(place, sizeof(place), "function '%s'", function);
    else snprintf(place, sizeof(place), "offset 0x%llx", (unsigned long long)offset);
    if (code == -ENOENT && strchr(binary, '/') && !strstr(binary, "!/") && access(binary, F_OK)) {
        snprintf(text, sizeof(text), "cannot probe %s: '%s%s' does not exist", place, more, path);
    } else if (code == -ENOENT) {
        snprintf(text, sizeof(text), "%s not found in '%s%s': check the name, or whether the binary is stripped",
            place, more, path);
    } else {
        if (code == -ESRCH) snprintf(process, sizeof(process), ": process %d does not exist", pid);
        snprintf(text, sizeof(text), "cannot probe %s in '%s%s'%s%s", place, more, path, process,
            code == -EOPNOTSUPP ? ": no BPF link support for user probes" : "");
    }
    return fail(LMB_GENERIC_OP_ATTACH, LMB_GENERIC_DOMAIN_LIBBPF, code, text);
}

int32_t lmb_object_attach_uprobe_v1(struct lmb_object *object,
        const struct lmb_uprobe_options_v1 *opts, struct lmb_link **out) {
    const uint32_t op = LMB_GENERIC_OP_ATTACH;
    char binary[LMB_GENERIC_MAX_PATH_BYTES + 1], function[257] = "";
    if (!out || !lmb_generic_check_span(out, sizeof(*out)))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid link output");
    *out = NULL;
    if (!opts || !lmb_generic_check_span(opts, sizeof(*opts)) ||
        !lmb_check_header(opts->abi_version, opts->struct_size, sizeof(*opts)))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid uprobe options header");
    if (!text_valid(opts->program) || (opts->function.len && !text_valid(opts->function)))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid uprobe program or function name");
    /* A path is raw bytes, not text. */
    if (!opts->binary.len || opts->binary.len > LMB_GENERIC_MAX_PATH_BYTES ||
        !lmb_generic_check_span(opts->binary.ptr, opts->binary.len) ||
        memchr(opts->binary.ptr, 0, (size_t)opts->binary.len))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid uprobe binary path");
    if (opts->retprobe > 1)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "uprobe retprobe must be 0 or 1");
    if (opts->pid < -1)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "uprobe pid must be -1, 0 or a process ID");
    if (!opts->function.len && !opts->offset)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "uprobe needs a function or an offset");
    /* The kernel takes the return address from the stack, where it is only
     * at the first instruction. Without a name there is nothing to check. */
    if (opts->retprobe && opts->function.len && opts->offset)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "a return probe must sit at the start of the function");
    if (opts->offset > INT64_MAX)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "uprobe offset is too large");
    if (lmb_generic_ranges_overlap(out, sizeof(*out), opts, sizeof(*opts)) ||
        lmb_generic_ranges_overlap(out, sizeof(*out), opts->program.ptr, opts->program.len) ||
        lmb_generic_ranges_overlap(out, sizeof(*out), opts->binary.ptr, opts->binary.len) ||
        lmb_generic_ranges_overlap(out, sizeof(*out), opts->function.ptr, opts->function.len))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "link output aliases uprobe input");
    int32_t code;
    struct bpf_program *program = loaded_program(object, opts->program, &code);
    if (!program) return code;
    if (!uprobe_program_ok(program, opts->retprobe))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EOPNOTSUPP, "program is not the requested user probe kind");
    if (bpf_program__fd(program) < 0)
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "user probe has no loaded FD");
    memcpy(binary, opts->binary.ptr, (size_t)opts->binary.len); binary[opts->binary.len] = 0;
    if (opts->function.len) text_copy(function, opts->function);
    struct lmb_link *child;
    code = new_child(object, &child);
    if (code) return code;
    /* LINK mode never falls back to tracefs events. Those take the path as
     * command text and stay behind when the process is killed. */
    struct bpf_uprobe_opts native = {.sz = sizeof(native), .retprobe = opts->retprobe != 0,
        .func_name = function[0] ? function : NULL, .attach_mode = PROBE_ATTACH_MODE_LINK};
    child->link = bpf_program__attach_uprobe_opts(program, opts->pid, binary,
        (size_t)opts->offset, &native);
    code = (int32_t)libbpf_get_error(child->link);
    if (code) {
        drop_child(child);
        return uprobe_failed(code, binary, function, opts->offset, opts->pid);
    }
    *out = child; lmb_generic_clear(); return 0;
}

int32_t lmb_link_close_v1(struct lmb_link **cell) {
    const uint32_t op = LMB_GENERIC_OP_LINK_CLOSE;
    /* Closing nothing succeeds: a null cell is a no-op that neither
     * records nor clears the thread diagnostic, matching lmb_close. */
    if (!cell) return 0;
    if (!lmb_generic_check_span(cell, sizeof(*cell)))
        return fail(op, LMB_GENERIC_DOMAIN_BRIDGE, -EINVAL, "invalid link cell");
    if (*cell) {
        struct lmb_link *child = *cell;
        struct lmb_object *parent = child->parent;
        uint32_t domain = LMB_GENERIC_DOMAIN_LIBBPF;
        int32_t code;
        if (child->link) {
            code = bpf_link__destroy(child->link);
        } else {
            domain = LMB_GENERIC_DOMAIN_POSIX;
            code = close(child->fd) ? -errno : 0;
        }
        *cell = NULL; free(child); lmb_object_unref_v1(parent);
        if (code) return fail(op, domain, code, "link destruction failed");
    }
    lmb_generic_clear(); return 0;
}
