#include "atto/native/abi.h"
static int32_t sum(const atto_bytes_v1 *input, int64_t *out) {
    int64_t total = 0;
    for (uint64_t i = 0; i < input->length; ++i) total += input->data[i];
    *out = total;
    return 0;
}
static const atto_bytes_export_v1 exports[] = {{"sum", sum}};
static const atto_bytes_module_v1 module = {
    {1, ATTO_DEP_BYTES_MINOR, sizeof module, 0, "bytes", 0}, 1, exports
};
const atto_module_v1 *atto_dep_query_v1(void) { return &module.base; }
