/* SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception */
/* XDP and user probe attachment, and name listing, without a kernel.
 *
 * The object is parsed by the real libbpf. Loading, link creation and
 * successful probe attachment are replaced by checks of the arguments.
 * A function that does not exist goes through the real libbpf lookup,
 * which reads the binary and fails before any system call for a probe. */
#include <fcntl.h>
#include <limits.h>
#include <linux/if_link.h>
#include <sys/stat.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "generic_internal.h"
#include "testutil.h"

static struct {
    unsigned xdp, uprobe, destroyed;
    int fail;
    int prog_fd;
    int ifindex;
    uint32_t flags;
    const char *program, *binary, *function;
    size_t offset;
    int pid;
    int retprobe;
    int last_fd;
} seen;
static const char *borrowed_binary, *borrowed_function;

int __wrap_bpf_object__load(struct bpf_object *obj) { return obj ? 0 : -EINVAL; }
int __wrap_bpf_program__fd(const struct bpf_program *p) { (void)p; return seen.prog_fd; }

int __wrap_bpf_link_create(int prog_fd, int target_fd, enum bpf_attach_type type,
        const struct bpf_link_create_opts *opts) {
    seen.xdp++;
    LMB_CHECK(prog_fd == seen.prog_fd && type == BPF_XDP, "xdp-arguments", "program and type");
    LMB_CHECK(opts && opts->sz == sizeof(*opts), "xdp-options", "complete native options");
    seen.ifindex = target_fd; seen.flags = opts->flags;
    if (seen.fail) { errno = -seen.fail; return seen.fail; }
    seen.last_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    return seen.last_fd;
}

struct bpf_link *__real_bpf_program__attach_uprobe_opts(const struct bpf_program *, pid_t,
    const char *, size_t, const struct bpf_uprobe_opts *);
struct bpf_link *__wrap_bpf_program__attach_uprobe_opts(const struct bpf_program *program,
        pid_t pid, const char *binary, size_t offset, const struct bpf_uprobe_opts *opts) {
    static char binary_copy[5000], function_copy[300];
    seen.uprobe++;
    LMB_CHECK(opts && opts->sz == sizeof(*opts) && !opts->ref_ctr_offset && !opts->bpf_cookie,
        "uprobe-options", "complete native options without extras");
    LMB_CHECK(opts->attach_mode == PROBE_ATTACH_MODE_LINK, "uprobe-link",
        "a kernel link, never a tracefs event that outlives the process");
    LMB_CHECK(binary != borrowed_binary && (!opts->func_name || opts->func_name != borrowed_function),
        "uprobe-copies", "terminated copies of the caller's bytes");
    if (opts->func_name && strstr(opts->func_name, "absent"))
        return __real_bpf_program__attach_uprobe_opts(program, pid, binary, offset, opts);
    snprintf(binary_copy, sizeof(binary_copy), "%s", binary);
    snprintf(function_copy, sizeof(function_copy), "%s", opts->func_name ? opts->func_name : "");
    seen.program = bpf_program__name(program); seen.binary = binary_copy;
    seen.function = opts->func_name ? function_copy : NULL;
    seen.offset = offset; seen.pid = pid; seen.retprobe = opts->retprobe;
    if (seen.fail) { errno = -seen.fail; return NULL; }
    return calloc(1, 16);
}
int __wrap_bpf_link__destroy(struct bpf_link *link) {
    LMB_CHECK(link != NULL, "destroy", "only owned native links");
    seen.destroyed++; free(link); return 0;
}

static struct lmb_span_v1 span(const char *s) {
    return (struct lmb_span_v1){(const uint8_t *)s, strlen(s)};
}
static struct lmb_generic_error_v1 last_error(void) {
    struct lmb_generic_error_v1 e = {.abi_version = 1, .struct_size = sizeof(e)};
    LMB_CHECK(lmb_generic_last_error_v1(&e) == 0, "last-error", "readable record");
    return e;
}
static void diagnosed(const char *name, uint32_t op, uint32_t domain, int code) {
    struct lmb_generic_error_v1 e = last_error();
    LMB_CHECK(e.operation == op && e.domain == domain && e.code == code && e.msg_len, name,
        "record is op=%u domain=%u code=%d", e.operation, e.domain, e.code);
}
static void says(const char *name, const char *part) {
    struct lmb_generic_error_v1 e = last_error();
    LMB_CHECK(strstr((const char *)e.message, part) != NULL, name,
        "message lacks '%s': %s", part, e.message);
}
static struct lmb_xdp_options_v1 xdp_options(void) {
    return (struct lmb_xdp_options_v1){.abi_version = 1, .struct_size = 32,
        .program = span("count_frames"), .ifindex = 7};
}
static struct lmb_uprobe_options_v1 uprobe_options(const char *binary) {
    return (struct lmb_uprobe_options_v1){.abi_version = 1, .struct_size = 72,
        .program = span("on_entry"), .binary = span(binary),
        .function = span("lmb_target_work"), .pid = -1};
}

static void xdp_refused(const char *name, struct lmb_object *object,
        const struct lmb_xdp_options_v1 *opts, int code) {
    struct lmb_link *link = (void *)1;
    unsigned calls = seen.xdp, refs = object ? atomic_load(&object->refs) : 0;
    int got = lmb_object_attach_xdp_v1(object, opts, &link);
    LMB_CHECK(got == code && !link && seen.xdp == calls, name, "refused with %d before native work, got %d", code, got);
    LMB_CHECK(!object || atomic_load(&object->refs) == refs, name, "no reference kept");
    diagnosed(name, 10, 4, code);
}
static void uprobe_refused(const char *name, struct lmb_object *object,
        const struct lmb_uprobe_options_v1 *opts, int code) {
    struct lmb_link *link = (void *)1;
    unsigned calls = seen.uprobe, refs = object ? atomic_load(&object->refs) : 0;
    int got = lmb_object_attach_uprobe_v1(object, opts, &link);
    LMB_CHECK(got == code && !link && seen.uprobe == calls, name, "refused with %d before native work, got %d", code, got);
    LMB_CHECK(!object || atomic_load(&object->refs) == refs, name, "no reference kept");
    diagnosed(name, 10, 4, code);
}

static void test_xdp(struct lmb_object *object) {
    struct lmb_xdp_options_v1 good = xdp_options(), bad;
    struct lmb_link *link = NULL;
#define XDP_BAD(name, code, change) do { bad = good; change; xdp_refused("xdp-refuse-" name, object, &bad, code); } while (0)
    xdp_refused("xdp-refuse-null-object", NULL, &good, -EINVAL);
    xdp_refused("xdp-refuse-null-options", object, NULL, -EINVAL);
    LMB_CHECK(lmb_object_attach_xdp_v1(object, &good, NULL) == -EINVAL, "xdp-refuse-null-output", "output required");
    XDP_BAD("version", -EINVAL, bad.abi_version = 2);
    XDP_BAD("short", -EINVAL, bad.struct_size = 31);
    XDP_BAD("long", -EINVAL, bad.struct_size = 33);
    XDP_BAD("no-interface", -EINVAL, bad.ifindex = 0);
    XDP_BAD("negative-interface", -EINVAL, bad.ifindex = 0x80000000u);
    XDP_BAD("mode", -EINVAL, bad.mode = 3);
    XDP_BAD("high-mode", -EINVAL, bad.mode = 0x80000000u);
    XDP_BAD("empty-program", -EINVAL, bad.program.len = 0);
    XDP_BAD("null-program", -EINVAL, bad.program.ptr = NULL);
    XDP_BAD("long-program", -EINVAL, bad.program.len = 257);
    XDP_BAD("missing-program", -ENOENT, bad.program = span("missing"));
    XDP_BAD("wrong-type", -EOPNOTSUPP, bad.program = span("on_entry"));
    XDP_BAD("cpumap", -EOPNOTSUPP, bad.program = span("on_cpumap"));
    XDP_BAD("not-loaded-program", -EINVAL, seen.prog_fd = -1);
    seen.prog_fd = 12345;
    bad = good;
    LMB_CHECK(lmb_object_attach_xdp_v1(object, &bad, (struct lmb_link **)&bad.program) == -EINVAL,
        "xdp-refuse-alias", "output inside the options");

    const uint32_t flags[] = {0, XDP_FLAGS_SKB_MODE, XDP_FLAGS_DRV_MODE};
    for (uint32_t mode = 0; mode < 3; mode++) {
        long fds = lmb_count_fds();
        good.mode = mode; seen.fail = 0;
        LMB_CHECK(lmb_object_attach_xdp_v1(object, &good, &link) == 0 && link, "xdp-attach", "mode %u", mode);
        LMB_CHECK(seen.ifindex == 7 && seen.flags == flags[mode], "xdp-flags", "mode %u became %u", mode, seen.flags);
        LMB_CHECK(lmb_object_close_v1(&object) == -EBUSY && object, "xdp-owner", "link keeps the object");
        LMB_CHECK(lmb_link_close_v1(&link) == 0 && !link, "xdp-close", "close succeeds");
        LMB_CHECK(fcntl(seen.last_fd, F_GETFD) == -1 && lmb_count_fds() == fds, "xdp-close-fd", "the link descriptor is closed");
        LMB_CHECK(atomic_load(&object->refs) == 1, "xdp-close-reference", "reference dropped");
        LMB_CHECK(lmb_link_close_v1(&link) == 0, "xdp-close-again", "closing nothing succeeds");
    }
    /* A teardown error is reported once and still consumes the link. */
    LMB_CHECK(lmb_object_attach_xdp_v1(object, &good, &link) == 0 && link, "xdp-attach", "again");
    close(seen.last_fd);
    LMB_CHECK(lmb_link_close_v1(&link) == -EBADF && !link && atomic_load(&object->refs) == 1,
        "xdp-close-error", "signed error, no kept owner");
    diagnosed("xdp-close-error", 11, 1, -EBADF);

    static const struct { int code; const char *part; } failures[] = {
        {-EBUSY, "another XDP program"}, {-EEXIST, "another XDP program"},
        {-EINVAL, "interface index 7"}, {-EOPNOTSUPP, "does not support"},
        {-EPERM, "interface index 7"}};
    for (unsigned i = 0; i < sizeof(failures) / sizeof(*failures); i++) {
        seen.fail = failures[i].code; link = (void *)1;
        LMB_CHECK(lmb_object_attach_xdp_v1(object, &good, &link) == seen.fail && !link, "xdp-native-failure", "%d", seen.fail);
        diagnosed("xdp-native-failure", 10, 3, seen.fail);
        says("xdp-native-failure", failures[i].part); says("xdp-native-failure", "interface index 7");
        LMB_CHECK(atomic_load(&object->refs) == 1, "xdp-native-failure", "reference returned");
    }
    seen.fail = 0;
}

static void test_uprobe(struct lmb_object *object, const char *target, const char *stripped) {
    struct lmb_uprobe_options_v1 good = uprobe_options(target), bad;
    struct lmb_link *link = NULL;
#define UPROBE_BAD(name, code, change) do { bad = good; change; uprobe_refused("uprobe-refuse-" name, object, &bad, code); } while (0)
    uprobe_refused("uprobe-refuse-null-object", NULL, &good, -EINVAL);
    uprobe_refused("uprobe-refuse-null-options", object, NULL, -EINVAL);
    LMB_CHECK(lmb_object_attach_uprobe_v1(object, &good, NULL) == -EINVAL, "uprobe-refuse-null-output", "output required");
    UPROBE_BAD("version", -EINVAL, bad.abi_version = 0);
    UPROBE_BAD("short", -EINVAL, bad.struct_size = 64);
    UPROBE_BAD("long", -EINVAL, bad.struct_size = 80);
    UPROBE_BAD("empty-program", -EINVAL, bad.program.len = 0);
    UPROBE_BAD("empty-binary", -EINVAL, bad.binary.len = 0);
    UPROBE_BAD("null-binary", -EINVAL, bad.binary.ptr = NULL);
    UPROBE_BAD("long-binary", -EINVAL, bad.binary.len = 4097);
    UPROBE_BAD("nul-in-binary", -EINVAL, (bad.binary.ptr = (const uint8_t *)"/a\0b", bad.binary.len = 4));
    UPROBE_BAD("long-function", -EINVAL, bad.function.len = 257);
    UPROBE_BAD("null-function", -EINVAL, bad.function.ptr = NULL);
    UPROBE_BAD("nul-in-function", -EINVAL, (bad.function.ptr = (const uint8_t *)"a\0b", bad.function.len = 3));
    UPROBE_BAD("no-place", -EINVAL, bad.function.len = 0);
    UPROBE_BAD("offset", -EINVAL, bad.offset = UINT64_C(1) << 63);
    UPROBE_BAD("pid", -EINVAL, bad.pid = -2);
    UPROBE_BAD("lowest-pid", -EINVAL, bad.pid = INT32_MIN);
    UPROBE_BAD("retprobe", -EINVAL, bad.retprobe = 2);
    /* Refused before the object is looked at: there is none here. */
    bad = good; bad.program = span("on_return"); bad.retprobe = 1; bad.offset = 4;
    uprobe_refused("uprobe-refuse-return-inside-function", NULL, &bad, -EINVAL);
    says("uprobe-refuse-return-inside-function", "return probe must sit at the start of the function");
    uprobe_refused("uprobe-refuse-return-inside-function", object, &bad, -EINVAL);
    UPROBE_BAD("missing-program", -ENOENT, bad.program = span("missing"));
    UPROBE_BAD("wrong-type", -EOPNOTSUPP, bad.program = span("count_frames"));
    UPROBE_BAD("kprobe", -EOPNOTSUPP, bad.program = span("on_kprobe"));
    UPROBE_BAD("multi", -EOPNOTSUPP, bad.program = span("on_multi"));
    UPROBE_BAD("return-program-at-entry", -EOPNOTSUPP, bad.program = span("on_return"));
    UPROBE_BAD("entry-program-at-return", -EOPNOTSUPP, bad.retprobe = 1);
    UPROBE_BAD("not-loaded-program", -EINVAL, seen.prog_fd = -1);
    seen.prog_fd = 12345;
    bad = good;
    LMB_CHECK(lmb_object_attach_uprobe_v1(object, &bad, (struct lmb_link **)&bad.offset) == -EINVAL,
        "uprobe-refuse-alias", "output inside the options");

    static const struct { const char *program, *function; uint64_t offset; int pid; uint32_t retprobe; } cases[] = {
        {"on_entry", "lmb_target_work", 0, -1, 0},
        {"on_entry_sleepable", "lmb_target_work", 16, 0, 0},
        {"on_return", "lmb_target_work", 0, 4242, 1},
        {"on_entry", "", 0x1234, -1, 0},
        {"on_return", "", 0x1234, -1, 1}};
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); i++) {
        struct lmb_uprobe_options_v1 opts = good;
        opts.program = span(cases[i].program); opts.function = span(cases[i].function);
        opts.offset = cases[i].offset; opts.pid = cases[i].pid; opts.retprobe = cases[i].retprobe;
        borrowed_binary = (const char *)opts.binary.ptr; borrowed_function = (const char *)opts.function.ptr;
        unsigned destroyed = seen.destroyed;
        LMB_CHECK(lmb_object_attach_uprobe_v1(object, &opts, &link) == 0 && link, "uprobe-attach", "case %u", i);
        LMB_CHECK(!strcmp(seen.program, cases[i].program) && !strcmp(seen.binary, target) &&
            (cases[i].function[0] ? seen.function && !strcmp(seen.function, cases[i].function) : !seen.function) &&
            seen.offset == cases[i].offset && seen.pid == cases[i].pid && seen.retprobe == (int)cases[i].retprobe,
            "uprobe-forward", "every field of case %u", i);
        LMB_CHECK(lmb_object_close_v1(&object) == -EBUSY && object, "uprobe-owner", "link keeps the object");
        LMB_CHECK(lmb_link_close_v1(&link) == 0 && !link && seen.destroyed == destroyed + 1 &&
            atomic_load(&object->refs) == 1, "uprobe-close", "destroyed once");
    }

    /* The name is wrong, or the symbols are gone: name function and binary. */
    bad = good; bad.function = span("lmb_absent"); link = (void *)1;
    LMB_CHECK(lmb_object_attach_uprobe_v1(object, &bad, &link) == -ENOENT && !link, "uprobe-missing-function", "refused");
    diagnosed("uprobe-missing-function", 10, 2, -ENOENT);
    says("uprobe-missing-function", "'lmb_absent'"); says("uprobe-missing-function", target);
    LMB_CHECK(atomic_load(&object->refs) == 1, "uprobe-missing-function", "reference returned");
    bad.binary = span(stripped);
    LMB_CHECK(lmb_object_attach_uprobe_v1(object, &bad, &link) == -ENOENT && !link, "uprobe-stripped", "refused");
    says("uprobe-stripped", "'lmb_absent'"); says("uprobe-stripped", stripped); says("uprobe-stripped", "stripped");
    bad.binary = span("/lmb/no/such/file");
    LMB_CHECK(lmb_object_attach_uprobe_v1(object, &bad, &link) == -ENOENT && !link, "uprobe-missing-binary", "refused");
    says("uprobe-missing-binary", "'/lmb/no/such/file' does not exist");
    /* A path too long for the message keeps its end and the function. */
    char longest[4097]; memset(longest, 'd', 4096); longest[0] = '/'; longest[4096] = 0;
    memcpy(longest + 4090, "/final", 6); bad.binary = span(longest);
    LMB_CHECK(lmb_object_attach_uprobe_v1(object, &bad, &link) < 0 && !link, "uprobe-long-path", "refused");
    says("uprobe-long-path", "'lmb_absent'"); says("uprobe-long-path", "/final'");

    static const struct { int code; const char *part; } failures[] = {
        {-ESRCH, "process 99 "}, {-ENOTSUP, "BPF link"}, {-EPERM, "'lmb_target_work'"}, {-EACCES, "'lmb_target_work'"}};
    for (unsigned i = 0; i < sizeof(failures) / sizeof(*failures); i++) {
        bad = good; bad.pid = 99; seen.fail = failures[i].code; link = (void *)1;
        LMB_CHECK(lmb_object_attach_uprobe_v1(object, &bad, &link) == seen.fail && !link, "uprobe-native-failure", "%d", seen.fail);
        diagnosed("uprobe-native-failure", 10, 2, seen.fail);
        says("uprobe-native-failure", failures[i].part);
        LMB_CHECK(atomic_load(&object->refs) == 1, "uprobe-native-failure", "reference returned");
    }
    seen.fail = 0;
}

typedef int32_t (*name_fn)(struct lmb_object *, uint32_t, struct lmb_out_span_v1, uint64_t *);
static void test_names(struct lmb_object *object, name_fn read_name, uint32_t op,
        const char *const *want, uint32_t count) {
    uint8_t text[64]; uint64_t needed;
    struct lmb_out_span_v1 out = {text, sizeof(text)};
    for (uint32_t i = 0; i < count; i++) {
        size_t length = strlen(want[i]);
        memset(text, 0xa5, sizeof(text)); needed = 99;
        LMB_CHECK(read_name(object, i, out, &needed) == 0 && needed == length && !memcmp(text, want[i], length) &&
            text[length] == 0xa5, "name", "%s at %u", want[i], i);
        memset(text, 0xa5, sizeof(text)); needed = 99; out.len = length - 1;
        LMB_CHECK(read_name(object, i, out, &needed) == -ENOSPC && needed == length && text[0] == 0xa5,
            "name-short", "length without a partial copy");
        diagnosed("name-short", op, 4, -ENOSPC);
        needed = 99;
        LMB_CHECK(read_name(object, i, (struct lmb_out_span_v1){NULL, 0}, &needed) == -ENOSPC && needed == length,
            "name-size-query", "length without storage");
        out.len = length;
        LMB_CHECK(read_name(object, i, out, &needed) == 0 && needed == length, "name-exact", "exact storage");
        out.len = sizeof(text);
    }
    for (unsigned i = 0; i < 2; i++) {
        needed = 99; memset(text, 0xa5, sizeof(text));
        LMB_CHECK(read_name(object, i ? UINT32_MAX : count, out, &needed) == -ENOENT && !needed && text[0] == 0xa5,
            "name-end", "past the end");
        diagnosed("name-end", op, 4, -ENOENT);
    }
    needed = 99;
    LMB_CHECK(read_name(NULL, 0, out, &needed) == -EINVAL && !needed, "name-null-object", "refused");
    diagnosed("name-null-object", op, 4, -EINVAL);
    LMB_CHECK(read_name(object, 0, out, NULL) == -EINVAL, "name-null-needed", "refused");
    needed = 99;
    LMB_CHECK(read_name(object, 0, (struct lmb_out_span_v1){NULL, 8}, &needed) == -EINVAL && !needed,
        "name-null-output", "refused");
    LMB_CHECK(read_name(object, 0, (struct lmb_out_span_v1){(void *)(UINTPTR_MAX - 2), 8}, &needed) == -EINVAL,
        "name-wrapping-output", "refused");
    uint64_t shared[4] = {99, 99, 99, 99};
    LMB_CHECK(read_name(object, 0, (struct lmb_out_span_v1){(uint8_t *)shared, sizeof(shared)}, &shared[1]) == -EINVAL,
        "name-alias", "length inside the storage");
    diagnosed("name-alias", op, 4, -EINVAL);
}

int main(int argc, char **argv) {
    static const char *const programs[] = {"count_frames", "other_frames", "on_cpumap", "on_entry",
        "on_entry_sleepable", "on_return", "on_multi", "on_kprobe"};
    static const char *const maps[] = {"counts", "spare"};
    uint8_t *elf; uint64_t size;
    if (argc != 4 || lmb_read_file(argv[1], &elf, &size)) return 2;
    long baseline = lmb_count_fds();
    struct lmb_object_options_v1 opts = {.abi_version = 1, .struct_size = sizeof(opts)};
    struct lmb_object *object = NULL;
    seen.prog_fd = 12345;
    LMB_CHECK(lmb_object_open_v1(elf, size, &opts, &object) == 0 && object, "open", "real ELF parser");
    if (!object) return 1;
    test_names(object, lmb_object_program_name_v1, 21, programs, 8);
    test_names(object, lmb_object_map_name_v1, 22, maps, 2);
    struct lmb_xdp_options_v1 xdp = xdp_options();
    struct lmb_uprobe_options_v1 uprobe = uprobe_options(argv[2]);
    xdp_refused("xdp-refuse-unloaded", object, &xdp, -EINVAL);
    uprobe_refused("uprobe-refuse-unloaded", object, &uprobe, -EINVAL);
    LMB_CHECK(lmb_object_load_v1(object) == 0, "load", "controlled no-kernel load");
    test_names(object, lmb_object_program_name_v1, 21, programs, 8);
    test_xdp(object);
    test_uprobe(object, argv[2], argv[3]);

    /* The object is released first: both kinds of link stay valid. */
    struct lmb_link *links[2] = {NULL, NULL};
    LMB_CHECK(lmb_object_attach_xdp_v1(object, &xdp, &links[0]) == 0 &&
        lmb_object_attach_uprobe_v1(object, &uprobe, &links[1]) == 0, "release-setup", "two links");
    lmb_object_release_v1(&object);
    LMB_CHECK(!object && links[0] && atomic_load(&links[0]->parent->refs) == 2 &&
        fcntl(seen.last_fd, F_GETFD) != -1, "release", "links keep the native object");
    LMB_CHECK(lmb_link_close_v1(&links[0]) == 0 && lmb_link_close_v1(&links[1]) == 0, "release-close", "both close");
    LMB_CHECK(lmb_count_fds() == baseline, "descriptors", "back to the start");
    free(elf);
    return lmb_failures ? 1 : 0;
}
