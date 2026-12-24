/* SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception */

/* The public C surface, written out a second time.
 *
 * Each prototype below repeats a declaration from the public headers, so a
 * changed parameter or return type stops the build here. Each assertion
 * repeats a published constant. The program then links every entry point
 * against the shipped shared library. A deliberate ABI change edits this
 * file together with the headers and docs/abi-v1.md or
 * docs/generic-abi-v1.md. Struct layouts are asserted in the headers; the
 * exact export list and SONAME are checked by generic_map_keys and
 * check_exports.sh.
 */
#include <stdio.h>

#include "libbpf_mojo.h"
#include "libbpf_mojo_generic.h"

/* Session ABI: docs/abi-v1.md */
int32_t lmb_open(const uint8_t *elf, uint64_t elf_bytes,
                 const struct lmb_options_v1 *options,
                 struct lmb_session **out);
int32_t lmb_load(struct lmb_session *session);
int32_t lmb_attach(struct lmb_session *session,
                   const struct lmb_attach_v1 *sites, uint32_t count);
int32_t lmb_poll(struct lmb_session *session, uint8_t *dst,
                 uint32_t capacity, uint32_t *written, uint32_t *required,
                 int32_t timeout_ms);
int32_t lmb_map_info(struct lmb_session *session,
                     const struct lmb_name_v1 *name,
                     struct lmb_map_info_v1 *out);
int32_t lmb_map_read(struct lmb_session *session,
                     const struct lmb_name_v1 *name, const uint8_t *key,
                     uint32_t key_bytes, uint8_t *dst, uint32_t capacity,
                     uint32_t *required);
int32_t lmb_map_write(struct lmb_session *session,
                      const struct lmb_name_v1 *name, const uint8_t *key,
                      uint32_t key_bytes, const uint8_t *value,
                      uint32_t value_bytes);
int32_t lmb_stats(struct lmb_session *session, struct lmb_stats_v1 *out);
int32_t lmb_last_error(struct lmb_error_v1 *out);
int32_t lmb_detach(struct lmb_session *session);
int32_t lmb_close(struct lmb_session **session);

/* Generic ABI: docs/generic-abi-v1.md */
int32_t lmb_object_open_v1(const uint8_t *elf, uint64_t elf_bytes,
                           const struct lmb_object_options_v1 *opts,
                           struct lmb_object **out);
int32_t lmb_object_configure_program_v1(
    struct lmb_object *object, const struct lmb_program_options_v1 *opts);
int32_t lmb_object_load_v1(struct lmb_object *object);
int32_t lmb_object_program_info_v1(struct lmb_object *object,
                                   const struct lmb_name_v1 *name,
                                   struct lmb_program_info_v1 *out);
int32_t lmb_object_map_info_v1(struct lmb_object *object,
                               const struct lmb_name_v1 *name,
                               struct lmb_map_info_v1 *out);
int32_t lmb_object_close_v1(struct lmb_object **object);
void lmb_object_release_v1(struct lmb_object **object);
int32_t lmb_generic_last_error_v1(struct lmb_generic_error_v1 *out);
int32_t lmb_object_map_lookup_v1(struct lmb_object *object,
                                 const struct lmb_name_v1 *name,
                                 const uint8_t *key, uint64_t key_bytes,
                                 uint8_t *value, uint64_t capacity,
                                 uint64_t *needed);
int32_t lmb_object_map_update_v1(struct lmb_object *object,
                                 const struct lmb_name_v1 *name,
                                 const uint8_t *key, uint64_t key_bytes,
                                 const uint8_t *value, uint64_t value_bytes,
                                 uint64_t flags);
int32_t lmb_object_map_delete_v1(
    struct lmb_object *object, const struct lmb_name_v1 *name,
    const uint8_t *key, uint64_t key_bytes, uint64_t flags);
int32_t lmb_object_map_next_key_v1(
    struct lmb_object *object, const struct lmb_name_v1 *name,
    uint32_t has_current, const uint8_t *current, uint64_t current_bytes,
    uint8_t *next, uint64_t capacity, uint64_t *needed);
int32_t lmb_program_test_run_v1(
    struct lmb_object *object, const struct lmb_name_v1 *program,
    const struct lmb_program_test_options_v1 *opts,
    struct lmb_program_test_result_v1 *out);
int32_t lmb_object_attach_v1(struct lmb_object *object,
                             const struct lmb_attach_options_v1 *opts,
                             struct lmb_link **out);
int32_t lmb_object_attach_xdp_v1(struct lmb_object *object,
                                 const struct lmb_xdp_options_v1 *opts,
                                 struct lmb_link **out);
int32_t lmb_object_attach_uprobe_v1(struct lmb_object *object,
                                    const struct lmb_uprobe_options_v1 *opts,
                                    struct lmb_link **out);
int32_t lmb_link_close_v1(struct lmb_link **link);
int32_t lmb_object_program_name_v1(struct lmb_object *object, uint32_t index,
                                   struct lmb_out_span_v1 out,
                                   uint64_t *needed);
int32_t lmb_object_map_name_v1(struct lmb_object *object, uint32_t index,
                               struct lmb_out_span_v1 out, uint64_t *needed);
int32_t lmb_buffer_open_v1(struct lmb_object *object,
                           const struct lmb_buffer_options_v1 *opts,
                           struct lmb_buffer **out);
int32_t lmb_buffer_poll_v1(struct lmb_buffer *buffer, uint8_t *dst,
                           uint64_t capacity, int32_t timeout_ms,
                           uint64_t *used, uint64_t *needed);
int32_t lmb_buffer_close_v1(struct lmb_buffer **buffer);
int32_t lmb_buffer_stats_v1(struct lmb_buffer *buffer,
                            struct lmb_buffer_stats_v1 *out);
int32_t lmb_object_ref_v1(struct lmb_object *object);
void lmb_object_unref_v1(struct lmb_object *object);
int32_t lmb_object_gen_v1(const struct lmb_object *object,
                          uint64_t *generation);
int32_t lmb_object_gen_check_v1(const struct lmb_object *object,
                                uint64_t expected);

#define SAME(name, value) _Static_assert((name) == (value), #name)

SAME(LMB_ABI_VERSION, 1);
SAME(LMB_FRAME_HEADER_SIZE, 8);
SAME(LMB_FRAME_VERSION, 1);
SAME(LMB_MAX_RAW_BYTES, 4096);
SAME(LMB_MAX_FRAME_BYTES, 4104);
SAME(LMB_MAX_NAME_BYTES, 256);
SAME(LMB_ERROR_MSG_CAP, 1024);
SAME(LMB_MAX_MSG_LEN, 1023);
SAME(LMB_MAX_ELF_BYTES, 16777216);

SAME(LMB_ATTACH_TRACEPOINT, 1);
SAME(LMB_ATTACH_TRACING, 2);
SAME(LMB_ATTACH_KPROBE, 3);
SAME(LMB_ATTACH_KRETPROBE, 4);

SAME(LMB_OP_NONE, 0);
SAME(LMB_OP_OPEN, 1);
SAME(LMB_OP_LOAD, 2);
SAME(LMB_OP_ATTACH, 3);
SAME(LMB_OP_POLL, 4);
SAME(LMB_OP_MAP_INFO, 5);
SAME(LMB_OP_MAP_READ, 6);
SAME(LMB_OP_MAP_WRITE, 7);
SAME(LMB_OP_STATS, 8);
SAME(LMB_OP_DETACH, 9);
SAME(LMB_OP_CLOSE, 10);

SAME(LMB_DOMAIN_NONE, 0);
SAME(LMB_DOMAIN_POSIX, 1);
SAME(LMB_DOMAIN_LIBBPF, 2);
SAME(LMB_DOMAIN_KERNEL, 3);
SAME(LMB_DOMAIN_BRIDGE, 4);

SAME(LMB_GENERIC_ABI_VERSION, 1);
SAME(LMB_GENERIC_MAX_NAME_BYTES, 256);
SAME(LMB_GENERIC_MAX_PATH_BYTES, 4096);
SAME(LMB_GENERIC_ERROR_MSG_CAP, 1024);
SAME(LMB_GENERIC_MAX_MSG_LEN, 1023);
SAME(LMB_GENERIC_MAX_RAW_BYTES, 4096);
SAME(LMB_GENERIC_MAX_FRAME_BYTES, 4104);
SAME(LMB_GENERIC_FRAME_HEADER_SIZE, 8);
SAME(LMB_GENERIC_FRAME_VERSION, 1);
SAME(LMB_GENERIC_MAX_LOG_BYTES, 1048576);
SAME(LMB_GENERIC_MAX_TEST_BYTES, 1048576);
SAME(LMB_GENERIC_MAX_ELF_BYTES, 16777216);
SAME(LMB_GENERIC_MAX_PROGRAMS, 4096);

SAME(LMB_AUTOLOAD_UNCHANGED, 0);
SAME(LMB_AUTOLOAD_ENABLE, 1);
SAME(LMB_AUTOLOAD_DISABLE, 2);

SAME(LMB_LOG_DISCARD, 0);
SAME(LMB_LOG_ON_FAILURE, 1);
SAME(LMB_LOG_ALWAYS, 2);
SAME(LMB_OBJECT_LOG_KEEP_END, 1);

SAME(LMB_MAP_UPDATE_ANY, 0);
SAME(LMB_MAP_UPDATE_NOEXIST, 1);
SAME(LMB_MAP_UPDATE_EXIST, 2);
SAME(LMB_MAP_UPDATE_LOCK, 4);

SAME(LMB_GENERIC_OP_NONE, 0);
SAME(LMB_GENERIC_OP_OBJECT_OPEN, 1);
SAME(LMB_GENERIC_OP_PROGRAM_CONFIGURE, 2);
SAME(LMB_GENERIC_OP_OBJECT_LOAD, 3);
SAME(LMB_GENERIC_OP_PROGRAM_INFO, 4);
SAME(LMB_GENERIC_OP_MAP_INFO, 5);
SAME(LMB_GENERIC_OP_OBJECT_CLOSE, 6);
SAME(LMB_GENERIC_OP_MAP_LOOKUP, 7);
SAME(LMB_GENERIC_OP_MAP_UPDATE, 8);
SAME(LMB_GENERIC_OP_TEST_RUN, 9);
SAME(LMB_GENERIC_OP_ATTACH, 10);
SAME(LMB_GENERIC_OP_LINK_CLOSE, 11);
SAME(LMB_GENERIC_OP_BUFFER_OPEN, 12);
SAME(LMB_GENERIC_OP_BUFFER_POLL, 13);
SAME(LMB_GENERIC_OP_BUFFER_CLOSE, 14);
SAME(LMB_GENERIC_OP_VIEW_REF, 15);
SAME(LMB_GENERIC_OP_VIEW_GEN, 16);
SAME(LMB_GENERIC_OP_VIEW_CHECK, 17);
SAME(LMB_GENERIC_OP_MAP_DELETE, 18);
SAME(LMB_GENERIC_OP_MAP_NEXT_KEY, 19);
SAME(LMB_GENERIC_OP_BUFFER_STATS, 20);
SAME(LMB_GENERIC_OP_PROGRAM_NAME, 21);
SAME(LMB_GENERIC_OP_MAP_NAME, 22);

SAME(LMB_GENERIC_DOMAIN_NONE, 0);
SAME(LMB_GENERIC_DOMAIN_POSIX, 1);
SAME(LMB_GENERIC_DOMAIN_LIBBPF, 2);
SAME(LMB_GENERIC_DOMAIN_KERNEL, 3);
SAME(LMB_GENERIC_DOMAIN_BRIDGE, 4);

SAME(LMB_ATTACH_FAMILY_TRACEPOINT, 1);
SAME(LMB_ATTACH_FAMILY_KPROBE, 3);
SAME(LMB_ATTACH_FAMILY_KRETPROBE, 4);

SAME(LMB_XDP_MODE_AUTO, 0);
SAME(LMB_XDP_MODE_GENERIC, 1);
SAME(LMB_XDP_MODE_NATIVE, 2);

typedef void (*entry_fn)(void);

int main(void) {
    static const entry_fn entries[] = {
        (entry_fn)lmb_open,
        (entry_fn)lmb_load,
        (entry_fn)lmb_attach,
        (entry_fn)lmb_poll,
        (entry_fn)lmb_map_info,
        (entry_fn)lmb_map_read,
        (entry_fn)lmb_map_write,
        (entry_fn)lmb_stats,
        (entry_fn)lmb_last_error,
        (entry_fn)lmb_detach,
        (entry_fn)lmb_close,
        (entry_fn)lmb_object_open_v1,
        (entry_fn)lmb_object_configure_program_v1,
        (entry_fn)lmb_object_load_v1,
        (entry_fn)lmb_object_program_info_v1,
        (entry_fn)lmb_object_map_info_v1,
        (entry_fn)lmb_object_close_v1,
        (entry_fn)lmb_object_release_v1,
        (entry_fn)lmb_generic_last_error_v1,
        (entry_fn)lmb_object_map_lookup_v1,
        (entry_fn)lmb_object_map_update_v1,
        (entry_fn)lmb_object_map_delete_v1,
        (entry_fn)lmb_object_map_next_key_v1,
        (entry_fn)lmb_program_test_run_v1,
        (entry_fn)lmb_object_attach_v1,
        (entry_fn)lmb_object_attach_xdp_v1,
        (entry_fn)lmb_object_attach_uprobe_v1,
        (entry_fn)lmb_link_close_v1,
        (entry_fn)lmb_object_program_name_v1,
        (entry_fn)lmb_object_map_name_v1,
        (entry_fn)lmb_buffer_open_v1,
        (entry_fn)lmb_buffer_poll_v1,
        (entry_fn)lmb_buffer_close_v1,
        (entry_fn)lmb_buffer_stats_v1,
        (entry_fn)lmb_object_ref_v1,
        (entry_fn)lmb_object_unref_v1,
        (entry_fn)lmb_object_gen_v1,
        (entry_fn)lmb_object_gen_check_v1,
    };
    const unsigned count = sizeof(entries) / sizeof(entries[0]);
    for (unsigned i = 0; i < count; i++) {
        if (entries[i] == NULL) {
            printf("FAIL abi_surface: entry %u did not resolve\n", i);
            return 1;
        }
    }
    printf("ok abi_surface: %u entry points\n", count);
    return 0;
}
