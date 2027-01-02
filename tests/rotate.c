#include "atto/native/abi.h"
#include <assert.h>
#include <string.h>

int main(void) {
    const atto_buffer_module_v1 *m = (const atto_buffer_module_v1 *)atto_dep_query_v1();
    assert(m->buffer_count == 1);
    const atto_buffer_fn_v1 rotate = m->buffer_exports[0].invoke;
    uint64_t n = 42;
    atto_bytes_v1 input = {NULL, 0};
    assert(rotate(&input, NULL, 0, &n) == 0 && n == 0);

    uint8_t src[258], dst[258];
    for (unsigned i = 0; i < 256; ++i) src[i + 1] = (uint8_t)i;
    input = (atto_bytes_v1){src + 1, 256};
    memset(dst, 0xa5, sizeof dst);
    assert(rotate(&input, dst + 1, 255, &n) != 0 && n == 0);
    for (unsigned i = 0; i < sizeof dst; ++i) assert(dst[i] == 0xa5);
    assert(rotate(&input, dst + 1, 256, &n) == 0 && n == 256);
    assert(dst[0] == 0xa5 && dst[257] == 0xa5);
    for (unsigned i = 0; i < 256; ++i) {
        assert(src[i + 1] == i);
        assert(dst[i + 1] == (uint8_t)((i << 1) | (i >> 7)));
    }

    atto_grant_v1 g = {ATTO_TENANT, 1, "rotate_codec", -1, atto_dep_query_v1};
    n = 42;
    assert(atto_call_buffer(&g, "rotate_left_blocking", &input, dst, sizeof dst, &n) == ATTO_DENIED);
    assert(n == 42 && dst[0] == 0xa5);
    g.profile = ATTO_REGULAR;
    input.length = 1;
    assert(atto_call_buffer(&g, "rotate_left_blocking", &input, dst, sizeof dst, &n) == ATTO_OK);
    assert(n == 1 && dst[0] == 0);
}
