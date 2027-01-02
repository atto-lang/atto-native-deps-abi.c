#ifndef ATTO_NATIVE_ABI_H
#define ATTO_NATIVE_ABI_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define ATTO_DEP_MAJOR 1u
#define ATTO_DEP_MINOR 0u
#define ATTO_DEP_I64_I64_TO_I64 1u
#define ATTO_DEP_LIMIT 256u

typedef int32_t (*atto_binary_v1)(int64_t, int64_t, int64_t *);
typedef struct {
    const char *name;
    uint32_t signature;
    uint32_t flags; /* reserved, must be zero */
    atto_binary_v1 invoke;
} atto_export_v1;

typedef struct {
    uint32_t major, minor, struct_size, count;
    const char *name;
    const atto_export_v1 *exports;
} atto_module_v1;

/* Optional minor 1 extension. The v1.0 prefix and scalar table are unchanged.
   A view is borrowed, read-only and valid only during the invocation. */
#define ATTO_DEP_BYTES_MINOR 1u
#define ATTO_DEP_BYTES_LIMIT (16u * 1024u * 1024u)
typedef struct {
    const uint8_t *data;
    uint64_t length;
} atto_bytes_v1;
typedef int32_t (*atto_bytes_fn_v1)(const atto_bytes_v1 *, int64_t *);
typedef struct {
    const char *name;
    atto_bytes_fn_v1 invoke;
} atto_bytes_export_v1;
typedef struct {
    atto_module_v1 base;
    uint32_t byte_count;
    const atto_bytes_export_v1 *byte_exports;
} atto_bytes_module_v1;

/* Minor 2 adds synchronous Bytes -> Bytes. Output storage is borrowed
   for this call only. On success set *written, including for empty output.
   Never retain any host pointer or write beyond capacity. */
#define ATTO_DEP_BUFFER_MINOR 2u
#define ATTO_DEP_BUFFER_LIMIT (1024u * 1024u)
typedef int32_t (*atto_buffer_fn_v1)(const atto_bytes_v1 *, uint8_t *data,
                                     uint64_t capacity, uint64_t *written);
typedef struct {
    const char *name;
    atto_buffer_fn_v1 invoke;
} atto_buffer_export_v1;
typedef struct {
    atto_bytes_module_v1 base;
    uint32_t buffer_count;
    const atto_buffer_export_v1 *buffer_exports;
} atto_buffer_module_v1;

typedef const atto_module_v1 *(*atto_query_v1)(void);
const atto_module_v1 *atto_dep_query_v1(void);

enum { ATTO_REGULAR = 1, ATTO_TENANT = 2 };
enum {
    ATTO_OK, ATTO_DENIED, ATTO_INVALID, ATTO_LOAD_ERROR,
    ATTO_BAD_ABI, ATTO_MISSING, ATTO_CALL_ERROR
};

/* Created exclusively by the trusted host. fd is a borrowed sealed Linux
   memfd containing the approved artifact. Static calls use the bound query. */
typedef struct {
    uint32_t profile, allow_native;
    const char *package;
    int fd;
    atto_query_v1 linked;
} atto_grant_v1;

/* Caller supplies writable, disjoint data and written storage. Both
   remain unchanged on failure. NULL data is legal for zero capacity. */
int32_t atto_call_buffer(const atto_grant_v1 *, const char *, const atto_bytes_v1 *,
                         uint8_t *data, uint64_t capacity, uint64_t *written);
int32_t atto_call_bytes(const atto_grant_v1 *, const char *, const atto_bytes_v1 *, int64_t *);
int32_t atto_call_static(const atto_grant_v1 *, const char *, int64_t, int64_t, int64_t *);
int32_t atto_call_dynamic(const atto_grant_v1 *, const char *, int64_t, int64_t, int64_t *);
#ifdef __cplusplus
}
#endif
#endif
