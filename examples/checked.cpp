#include "atto/native/abi.h"
#include <limits>
static int32_t divide(int64_t a, int64_t b, int64_t *out) noexcept {
    try {
        if (!b || (a == std::numeric_limits<int64_t>::min() && b == -1))
            throw 1;
        *out = a / b;
        return 0;
    } catch (...) { return 1; }
}
static const atto_export_v1 table[] = {
    {"divide", ATTO_DEP_I64_I64_TO_I64, 0, divide}
};
static const atto_module_v1 mod = {1, 0, sizeof mod, 1, "checked", table};
extern "C" const atto_module_v1 *atto_dep_query_v1(void) { return &mod; }
