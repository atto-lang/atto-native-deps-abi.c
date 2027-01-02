#include "atto/native/abi.h"

static int32_t reverse(const atto_bytes_v1 *input, uint8_t *output,
                       uint64_t capacity, uint64_t *written) {
    if (input->length > capacity) return 1;
    for (uint64_t i = 0; i < input->length; ++i)
        output[i] = input->data[input->length - 1 - i];
    *written = input->length;
    return 0;
}

const atto_module_v1 *atto_dep_query_v1(void) {
    static const atto_buffer_export_v1 exports[] = {{"reverse_blocking", reverse}};
    static const atto_buffer_module_v1 module = {
        {{ATTO_DEP_MAJOR, ATTO_DEP_BUFFER_MINOR, sizeof module, 0, "reverse", 0}, 0, 0},
        1, exports
    };
    return &module.base.base;
}
