/* SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception */

/* What a caller learns from real verifier logs that are longer than the
 * space for them. Requires collection privileges; reports SKIP without. */
#include "libbpf_mojo_generic.h"
#include "testutil.h"

#define WORKING_SIZE 1048576u
#define REASON "R1 invalid mem access 'scalar'"

static const char *const programs[] = {"accepted_huge", "refused_long",
                                       "refused_huge"};

/* Loads the named programs of the fixture and returns the load result. */
static int32_t load(const uint8_t *elf, uint64_t elf_len, uint32_t level,
                    uint32_t flags, uint64_t capacity, const char *first,
                    const char *second, struct lmb_object **object) {
    struct lmb_object_options_v1 o;
    size_t i;
    memset(&o, 0, sizeof(o));
    o.abi_version = LMB_GENERIC_ABI_VERSION;
    o.struct_size = sizeof(o);
    o.log_level = level;
    o.flags = flags;
    o.log_capacity = capacity;
    if (lmb_object_open_v1(elf, elf_len, &o, object) != 0) {
        LMB_FAIL("open", "the fixture must open");
        exit(1);
    }
    for (i = 0; i < sizeof(programs) / sizeof(programs[0]); i++) {
        struct lmb_program_options_v1 p;
        int wanted = strcmp(programs[i], first) == 0 ||
                     (second && strcmp(programs[i], second) == 0);
        memset(&p, 0, sizeof(p));
        p.abi_version = LMB_GENERIC_ABI_VERSION;
        p.struct_size = sizeof(p);
        p.program.ptr = (const uint8_t *)programs[i];
        p.program.len = strlen(programs[i]);
        p.autoload = wanted ? LMB_AUTOLOAD_ENABLE : LMB_AUTOLOAD_DISABLE;
        if (lmb_object_configure_program_v1(*object, &p) != 0) {
            LMB_FAIL("configure", "cannot select %s", programs[i]);
            exit(1);
        }
    }
    return lmb_object_load_v1(*object);
}

/* The text the caller gets in a window of the given size, NUL-terminated. */
static char *read_log(struct lmb_object *object, const char *program,
                      uint64_t window, struct lmb_program_info_v1 *info) {
    struct lmb_name_v1 name;
    char *text = calloc(1, (size_t)window + 1);
    if (!text)
        exit(1);
    lmb_make_name(&name, program);
    memset(info, 0, sizeof(*info));
    info->abi_version = LMB_GENERIC_ABI_VERSION;
    info->struct_size = sizeof(*info);
    info->log.ptr = (uint8_t *)text;
    info->log.len = window;
    LMB_CHECK(lmb_object_program_info_v1(object, &name, info) == 0,
              "info", "program info must succeed");
    printf("note %s: %zu of %llu log bytes\n", program, strlen(text),
           (unsigned long long)info->log_actual);
    return text;
}

static int ends_with(const char *text, const char *end) {
    size_t n = strlen(text), m = strlen(end);
    return n >= m && memcmp(text + n - m, end, m) == 0;
}

/* An accepted program loads although its log would not fit. The control
 * shows that the log really does not fit. */
static void accepted(const uint8_t *elf, uint64_t elf_len) {
    struct lmb_object *object = NULL;
    struct lmb_program_info_v1 info;
    char *text;
    int32_t rc = load(elf, elf_len, LMB_LOG_ON_FAILURE, 0, 4096,
                      "accepted_huge", NULL, &object);
    LMB_CHECK(rc == 0, "accepted-on-failure",
              "a valid program must load (rc=%d)", rc);
    text = read_log(object, "accepted_huge", 4096, &info);
    LMB_CHECK(info.log_actual == 0 && !info.log_truncated && !text[0],
              "accepted-no-log", "a loaded program leaves no log");
    free(text);
    lmb_object_close_v1(&object);
    rc = load(elf, elf_len, LMB_LOG_ALWAYS, 0, 4096, "accepted_huge", NULL,
              &object);
    LMB_CHECK(rc == -ENOSPC, "accepted-control",
              "its log must outgrow the working buffer (rc=%d)", rc);
    lmb_object_close_v1(&object);
}

/* A refusal with a log that fits the working buffer, not the capacity. */
static void refused_long(const uint8_t *elf, uint64_t elf_len) {
    struct lmb_object *object = NULL;
    struct lmb_program_info_v1 info;
    char *full, *text;
    size_t length;
    int32_t rc = load(elf, elf_len, LMB_LOG_ON_FAILURE,
                      LMB_OBJECT_LOG_KEEP_END, WORKING_SIZE, "accepted_huge",
                      "refused_long", &object);
    LMB_CHECK(rc == -EACCES, "refused-code",
              "the verifier's own code must arrive (rc=%d)", rc);
    text = read_log(object, "accepted_huge", 64, &info);
    LMB_CHECK(info.log_actual == 0, "refused-attribution",
              "the program that loaded must have no log");
    free(text);
    full = read_log(object, "refused_long", WORKING_SIZE, &info);
    length = strlen(full);
    LMB_CHECK(length > 65536 && info.log_actual == length &&
                  !info.log_truncated && strstr(full, REASON),
              "refused-full", "the whole log must fit (%zu bytes)", length);
    text = read_log(object, "refused_long", 2048, &info);
    LMB_CHECK(info.log_actual == length && info.log_truncated == 1 &&
                  strstr(text, REASON) && ends_with(full, text) &&
                  full[length - strlen(text) - 1] == '\n',
              "refused-window", "a small window must get the last lines");
    free(text);
    lmb_object_close_v1(&object);

    rc = load(elf, elf_len, LMB_LOG_ON_FAILURE, LMB_OBJECT_LOG_KEEP_END, 1024,
              "refused_long", NULL, &object);
    text = read_log(object, "refused_long", 65536, &info);
    LMB_CHECK(rc == -EACCES && strstr(text, REASON) && ends_with(full, text) &&
                  strlen(text) <= 1024 && strlen(text) > 512 &&
                  full[length - strlen(text) - 1] == '\n' &&
                  info.log_actual == length && info.log_truncated == 1,
              "refused-capacity",
              "a small capacity must keep the last lines and report the rest");
    printf("note refused_long ends with:\n%s", text);
    free(text);
    lmb_object_close_v1(&object);

    rc = load(elf, elf_len, LMB_LOG_ON_FAILURE, 0, 1024, "refused_long", NULL,
              &object);
    text = read_log(object, "refused_long", 65536, &info);
    LMB_CHECK(rc == -EACCES && strlen(text) == 1024 &&
                  memcmp(text, full, 1024) == 0 && info.log_actual == 1024 &&
                  !info.log_truncated,
              "refused-without-flag", "without the flag the start is kept");
    free(text);
    free(full);
    lmb_object_close_v1(&object);
}

/* A refusal with a log that does not even fit the working buffer. */
static void refused_huge(const uint8_t *elf, uint64_t elf_len) {
    struct lmb_object *object = NULL;
    struct lmb_program_info_v1 info;
    char *text;
    int32_t rc = load(elf, elf_len, LMB_LOG_ON_FAILURE,
                      LMB_OBJECT_LOG_KEEP_END, WORKING_SIZE, "refused_huge",
                      NULL, &object);
    LMB_CHECK(rc == -ENOSPC, "huge-code",
              "the kernel reports the overflow instead (rc=%d)", rc);
    text = read_log(object, "refused_huge", WORKING_SIZE, &info);
    LMB_CHECK(info.log_actual > WORKING_SIZE && info.log_truncated == 1 &&
                  strstr(text, REASON),
              "huge-reason", "the reason must survive the overflow");
    free(text);
    lmb_object_close_v1(&object);
}

int main(int argc, char **argv) {
    uint8_t *elf = NULL;
    uint64_t elf_len = 0;
    if (lmb_read_file(lmb_fixture(argc, argv), &elf, &elf_len) != 0) {
        LMB_FAIL("fixture-load", "cannot read the fixture");
        return 1;
    }
    if (!lmb_has_collection_privilege()) {
        free(elf);
        LMB_SKIP("missing collection privileges");
    }
    accepted(elf, elf_len);
    refused_long(elf, elf_len);
    refused_huge(elf, elf_len);
    free(elf);
    return lmb_failures ? 1 : 0;
}
