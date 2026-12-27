#include "atto/native/abi.h"
#include <assert.h>
#include <stddef.h>

static int queries, calls;
static int32_t fail(int64_t a, int64_t b, int64_t *out) {
    ++calls;
    *out = a ^ b;
    return 1;
}
static atto_export_v1 exports[] = {{"f", 1, 0, fail}, {"f", 1, 0, fail}};
static atto_module_v1 mod = {1, 0, sizeof mod, 1, "math", exports};
static const atto_module_v1 *query(void) { ++queries; return &mod; }

int main(void) {
    atto_grant_v1 g = {ATTO_TENANT, 1, "math", -1, query};
    int64_t out = 17;
#define CALL(key) atto_call_static(&g, key, 42, -9, &out)
    assert(CALL("f") == ATTO_DENIED);
    g.profile = 0;
    assert(CALL("f") == ATTO_DENIED);
    g.profile = ATTO_REGULAR;
    g.allow_native = 0;
    assert(CALL("f") == ATTO_DENIED && !queries);
    g.allow_native = 1;
#ifdef ATTO_TENANT_ONLY
    assert(CALL("f") == ATTO_DENIED && !queries);
    assert(atto_call_dynamic(&g, "f", 0, 0, &out) == ATTO_DENIED);
#else
    assert(CALL("../x") == ATTO_INVALID && !queries);
    assert(CALL("missing") == ATTO_MISSING);
#define BAD(field, value) do { atto_module_v1 saved = mod; mod.field = value; \
    assert(CALL("f") == ATTO_BAD_ABI); mod = saved; } while (0)
    BAD(major, 2); BAD(minor, 1); BAD(struct_size, 1); BAD(count, 0);
    BAD(count, 257); BAD(count, 2); BAD(name, "other"); BAD(exports, NULL);
    exports[0].flags = 1;
    assert(CALL("f") == ATTO_BAD_ABI);
    exports[0].flags = 0;
    exports[0].signature = 7;
    assert(CALL("f") == ATTO_BAD_ABI);
    exports[0].signature = 1;
    assert(!calls && CALL("f") == ATTO_CALL_ERROR && calls == 1 && out == 17);
    g.linked = atto_dep_query_v1;
    assert(CALL("maximum") == ATTO_OK && out == 42);
#endif
    return 0;
}
