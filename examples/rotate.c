#include "atto/native/abi.h"

// Only this wrapper knows the Atto layout. The assembly gets two borrowed
// byte spans of the same length and no other host or guest state.
extern void rotate_octets(const uint8_t *src, uint8_t *dst, uint64_t length);

static int32_t rotate(const atto_bytes_v1 *input, uint8_t *output,
                      uint64_t capacity, uint64_t *written) {
    if (input->length > capacity) return 1;
    rotate_octets(input->data, output, input->length);
    *written = input->length;
    return 0;
}

const atto_module_v1 *atto_dep_query_v1(void) {
    static const atto_buffer_export_v1 exports[] = {{"rotate_left_blocking", rotate}};
    static const atto_buffer_module_v1 module = {
        {{ATTO_DEP_MAJOR, ATTO_DEP_BUFFER_MINOR, sizeof module, 0, "rotate_codec", 0}, 0, 0},
        1, exports
    };
    return &module.base.base;
}
