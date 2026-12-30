#define _GNU_SOURCE
#include "loader.h"
#ifdef ATTO_TENANT_ONLY
int32_t atto_with_module(const atto_grant_v1 *g, const char *key, atto_loaded_fn fn, void *ctx) {
    (void)g; (void)key; (void)fn; (void)ctx;
    return ATTO_DENIED;
}
#define DENY(fn) int32_t fn(const atto_grant_v1 *g, const char *key, int64_t a, \
                            int64_t b, int64_t *out) { \
    (void)g; (void)key; (void)a; (void)b; (void)out; return ATTO_DENIED; }
DENY(atto_call_static)
DENY(atto_call_dynamic)
int32_t atto_call_bytes(const atto_grant_v1 *g, const char *key,
                        const atto_bytes_v1 *view, int64_t *out) {
    (void)g; (void)key; (void)view; (void)out;
    return ATTO_DENIED;
}
#else
#include <string.h>
#include <stddef.h>
#if defined(__linux__) && !defined(ATTO_STATIC_ONLY)
#include <dlfcn.h>
#include <link.h>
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
                        const char *key, int64_t a, int64_t b, int64_t *out,
                        const atto_bytes_v1 *view) {
    if (!m || m->major != ATTO_DEP_MAJOR || m->minor > ATTO_DEP_BYTES_MINOR ||
        m->struct_size < sizeof(*m) || m->count > ATTO_DEP_LIMIT ||
        !identifier(m->name) || strcmp(m->name, package) || (m->count && !m->exports))
        return ATTO_BAD_ABI;
    const atto_bytes_module_v1 *ext = NULL;
    if (m->minor == ATTO_DEP_BYTES_MINOR) {
        if (m->struct_size < sizeof(*ext)) return ATTO_BAD_ABI;
        ext = (const atto_bytes_module_v1 *)m;
        if (!ext->byte_exports || !ext->byte_count ||
            ext->byte_count > ATTO_DEP_LIMIT - m->count) return ATTO_BAD_ABI;
    } else if (!m->count) return ATTO_BAD_ABI;
    atto_binary_v1 call = NULL;
    for (uint32_t i = 0; i < m->count; ++i) {
        const atto_export_v1 *e = &m->exports[i];
        if (!identifier(e->name) || e->signature != ATTO_DEP_I64_I64_TO_I64 ||
            e->flags || !e->invoke) return ATTO_BAD_ABI;
        for (uint32_t j = 0; j < i; ++j)
            if (!strcmp(e->name, m->exports[j].name)) return ATTO_BAD_ABI;
        if (!strcmp(key, e->name)) call = e->invoke;
    }
    atto_bytes_fn_v1 bytes = NULL;
    for (uint32_t i = 0; ext && i < ext->byte_count; ++i) {
        const atto_bytes_export_v1 *e = &ext->byte_exports[i];
        if (!identifier(e->name) || !e->invoke) return ATTO_BAD_ABI;
        for (uint32_t j = 0; j < m->count; ++j)
            if (!strcmp(e->name, m->exports[j].name)) return ATTO_BAD_ABI;
        for (uint32_t j = 0; j < i; ++j)
            if (!strcmp(e->name, ext->byte_exports[j].name)) return ATTO_BAD_ABI;
        if (!strcmp(key, e->name)) bytes = e->invoke;
    }
    if (view ? !bytes : !call) return ATTO_MISSING;
    int64_t result = 0;
    if (view ? bytes(view, &result) : call(a, b, &result)) return ATTO_CALL_ERROR;
    *out = result;
    return ATTO_OK;
}

int32_t atto_call_static(const atto_grant_v1 *g, const char *key,
                         int64_t a, int64_t b, int64_t *out) {
    int rc = admit(g, key, out);
    if (rc) return rc;
    if (!g->linked || g->fd != -1) return ATTO_DENIED;
    return dispatch(g->linked(), g->package, key, a, b, out, NULL);
}

int32_t atto_with_module(const atto_grant_v1 *g, const char *key, atto_loaded_fn fn, void *ctx) {
    int64_t unused;
    int rc = admit(g, key, &unused);
    if (rc) return rc;
    if (!fn) return ATTO_INVALID;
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
    // dlsym also searches dependencies. Only the primary image may
    // supply the module entry point. Constructors have already run.
    struct link_map *primary = NULL;
    Dl_info origin;
    if (!sym || dlinfo(handle, RTLD_DI_LINKMAP, &primary) != 0 || !primary ||
        !dladdr(sym, &origin) || (uintptr_t)origin.dli_fbase != primary->l_addr) {
        dlclose(handle);
        return ATTO_BAD_ABI;
    }
    atto_query_v1 query = NULL;
    _Static_assert(sizeof query == sizeof sym, "unsupported function pointers");
    memcpy(&query, &sym, sizeof query);
    atto_grant_v1 bound = {ATTO_REGULAR, 1, g->package, -1, query};
    rc = query ? fn(&bound, key, ctx) : ATTO_BAD_ABI;
    if (dlclose(handle) && !rc) return ATTO_LOAD_ERROR;
    return rc;
#else
    (void)ctx;
    return ATTO_DENIED;
#endif
}

struct invocation {
    int64_t a, b, *out;
    const atto_bytes_v1 *view;
};

static int32_t invoke_once(const atto_grant_v1 *bound, const char *key, void *ctx) {
    struct invocation *call = ctx;
    return dispatch(bound->linked(), bound->package, key, call->a, call->b, call->out, call->view);
}

static int32_t dynamic_call(const atto_grant_v1 *g, const char *key,
                            int64_t a, int64_t b, int64_t *out, const atto_bytes_v1 *view) {
    int rc = admit(g, key, out);
    if (rc) return rc;
    struct invocation call = {a, b, out, view};
    return atto_with_module(g, key, invoke_once, &call);
}

int32_t atto_call_dynamic(const atto_grant_v1 *g, const char *key,
                          int64_t a, int64_t b, int64_t *out) {
    return dynamic_call(g, key, a, b, out, NULL);
}

int32_t atto_call_bytes(const atto_grant_v1 *g, const char *key,
                        const atto_bytes_v1 *view, int64_t *out) {
    int rc = admit(g, key, out);
    if (rc) return rc;
    if (!view || view->length > ATTO_DEP_BYTES_LIMIT ||
        (view->length && !view->data)) return ATTO_INVALID;
    if (!g->linked) return dynamic_call(g, key, 0, 0, out, view);
    if (g->fd != -1) return ATTO_DENIED;
    return dispatch(g->linked(), g->package, key, 0, 0, out, view);
}
#endif
