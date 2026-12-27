#include "atto/native/abi.h"
static int32_t maximum(int64_t a, int64_t b, int64_t *out) {
    *out = a > b ? a : b;
    return 0;
}
static const atto_export_v1 table[] = {
    {"maximum", ATTO_DEP_I64_I64_TO_I64, 0, maximum}
};
static const atto_module_v1 mod = {1, 0, sizeof mod, 1, "math", table};
const atto_module_v1 *atto_dep_query_v1(void) { return &mod; }
