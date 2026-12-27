#include "atto/native/abi.h"
extern int32_t xor_pair(int64_t, int64_t, int64_t *);
static const atto_export_v1 table[] = {
    {"xor_pair", ATTO_DEP_I64_I64_TO_I64, 0, xor_pair}
};
static const atto_module_v1 mod = {1, 0, sizeof mod, 1, "bits", table};
const atto_module_v1 *atto_dep_query_v1(void) { return &mod; }
