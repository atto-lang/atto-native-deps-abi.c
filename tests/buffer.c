#include "atto/native/abi.h"
#include <assert.h>
#include <string.h>

static int queries;
static atto_buffer_module_v1 mod;
static const atto_module_v1 *query(void) {
    ++queries;
    return &mod.base.base;
}
#ifndef ATTO_TENANT_ONLY
static int mode;
static int32_t partial(const atto_bytes_v1 *in, uint8_t *data, uint64_t cap, uint64_t *n) {
    (void)in;
    data[0] = 42;
    if (mode == 0) return 1;
    if (mode == 1) *n = cap + 1;
    return 0;
}
#endif
int main(void) {
    atto_grant_v1 g = {ATTO_TENANT, 1, "reverse", -1, query};
    uint8_t data[] = {1, 0, 255}, out[] = {9, 8, 7};
    atto_bytes_v1 view = {data, sizeof data};
    uint64_t n = 71;
#define CALL() atto_call_buffer(&g, "reverse_blocking", &view, out, sizeof out, &n)
    assert(CALL() == ATTO_DENIED && !queries);
    g.profile = ATTO_REGULAR;
#ifdef ATTO_TENANT_ONLY
    assert(CALL() == ATTO_DENIED && !queries);
#else
    g.allow_native = 0;
    assert(CALL() == ATTO_DENIED && !queries);
    g.allow_native = 1;
    assert(atto_call_buffer(&g,"x",&view,out,UINT64_MAX,&n) == ATTO_INVALID && !queries);
    assert(atto_call_buffer(&g,"x",&view,NULL,1,&n) == ATTO_INVALID && !queries);
    assert(atto_call_buffer(&g,"x",&view,out,1,NULL) == ATTO_INVALID && !queries);
    mod = *(const atto_buffer_module_v1 *)atto_dep_query_v1();
    atto_buffer_export_v1 table[2] = {{"reverse_blocking",partial},{"reverse_blocking",partial}};
    mod.buffer_exports = table;
    mod.buffer_count = 2;
    assert(CALL() == ATTO_BAD_ABI);
    mod.buffer_count = 1;
    mod.base.base.struct_size = sizeof mod.base;
    assert(CALL() == ATTO_BAD_ABI);
    mod.base.base.struct_size = sizeof mod;
    for (mode = 0; mode < 3; ++mode)
        assert(CALL() == ATTO_CALL_ERROR && n == 71 && !memcmp(out,"\011\010\007",3));
    g.linked = atto_dep_query_v1;
    assert(atto_call_buffer(&g,"reverse_blocking",&view,out,2,&n) == ATTO_CALL_ERROR);
#endif
    assert(n == 71 && !memcmp(out,"\011\010\007",3));
#ifndef ATTO_TENANT_ONLY
    assert(CALL() == ATTO_OK && n == 3 && !memcmp(out,"\377\000\001",3));
    view = (atto_bytes_v1){NULL,0};
    assert(atto_call_buffer(&g,"reverse_blocking",&view,NULL,0,&n) == ATTO_OK && n == 0);
#endif
}
