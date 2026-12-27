#define _GNU_SOURCE
#include "atto/native/abi.h"
#ifdef ATTO_TENANT_ONLY
#define DENY(fn) int32_t fn(const atto_grant_v1 *g, const char *key, int64_t a, \
                            int64_t b, int64_t *out) { \
    (void)g; (void)key; (void)a; (void)b; (void)out; return ATTO_DENIED; }
DENY(atto_call_static)
DENY(atto_call_dynamic)
#else
#include <string.h>
#include <stddef.h>
#if defined(__linux__) && !defined(ATTO_STATIC_ONLY)
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#endif

static int identifier(const char *s) {
    if (!s || !*s) return 0;
    for (unsigned i = 0; i < 64; ++i) {
        char c = s[i];
        if (!c) return 1;
        if (!(c == '_' || (c >= 'a' && c <= 'z') ||
              (i && c >= '0' && c <= '9'))) return 0;
    }
    return 0;
}

static int admit(const atto_grant_v1 *g, const char *key, int64_t *out) {
    if (!g || g->profile != ATTO_REGULAR || g->allow_native != 1)
        return ATTO_DENIED;
    return out && identifier(g->package) && identifier(key) ? ATTO_OK : ATTO_INVALID;
}

static int32_t dispatch(const atto_module_v1 *m, const char *package,
                        const char *key, int64_t a, int64_t b, int64_t *out) {
    if (!m || m->major != ATTO_DEP_MAJOR || m->minor > ATTO_DEP_MINOR ||
        m->struct_size < sizeof(*m) || !m->count || m->count > ATTO_DEP_LIMIT ||
        !identifier(m->name) || strcmp(m->name, package) || !m->exports)
        return ATTO_BAD_ABI;
    atto_binary_v1 call = NULL;
    for (uint32_t i = 0; i < m->count; ++i) {
        const atto_export_v1 *e = &m->exports[i];
        if (!identifier(e->name) || e->signature != ATTO_DEP_I64_I64_TO_I64 ||
            e->flags || !e->invoke) return ATTO_BAD_ABI;
        for (uint32_t j = 0; j < i; ++j)
            if (!strcmp(e->name, m->exports[j].name)) return ATTO_BAD_ABI;
        if (!strcmp(key, e->name)) call = e->invoke;
    }
    if (!call) return ATTO_MISSING;
    int64_t result = 0;
    if (call(a, b, &result)) return ATTO_CALL_ERROR;
    *out = result;
    return ATTO_OK;
}

int32_t atto_call_static(const atto_grant_v1 *g, const char *key,
                         int64_t a, int64_t b, int64_t *out) {
    int rc = admit(g, key, out);
    if (rc) return rc;
    if (!g->linked || g->fd != -1) return ATTO_DENIED;
    return dispatch(g->linked(), g->package, key, a, b, out);
}

int32_t atto_call_dynamic(const atto_grant_v1 *g, const char *key,
                          int64_t a, int64_t b, int64_t *out) {
    int rc = admit(g, key, out);
    if (rc) return rc;
#if defined(__linux__) && !defined(ATTO_STATIC_ONLY)
    if (g->linked || g->fd < 0) return ATTO_DENIED;
    const int required = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    int seals = fcntl(g->fd, F_GET_SEALS);
    if (seals < 0 || (seals & required) != required) return ATTO_DENIED;
    char path[64];
    snprintf(path, sizeof path, "/proc/self/fd/%d", g->fd);
    void *handle = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (!handle) return ATTO_LOAD_ERROR;
    void *sym = dlsym(handle, "atto_dep_query_v1");
    atto_query_v1 query = NULL;
    _Static_assert(sizeof query == sizeof sym, "unsupported function pointers");
    memcpy(&query, &sym, sizeof query);
    rc = query ? dispatch(query(), g->package, key, a, b, out) : ATTO_BAD_ABI;
    dlclose(handle);
    return rc;
#else
    (void)a; (void)b;
    return ATTO_DENIED;
#endif
}
#endif
