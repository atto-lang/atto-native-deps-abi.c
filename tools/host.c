#include "atto/native/abi.h"
#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

static int64_t number(const char *s) {
    char *end;
    errno = 0;
    intmax_t n = strtoimax(s, &end, 10);
    if (errno || end == s || *end || n < INT64_MIN || n > INT64_MAX) exit(64);
    return (int64_t)n;
}

int main(int argc, char **argv) {
    if (argc != 6) return 64;
    int64_t fd = number(argv[1]);
    if (fd < 0 || fd > INT32_MAX) return 64;
    atto_grant_v1 g = {ATTO_REGULAR, 1, argv[2], (int)fd, NULL};
    int64_t out;
    int rc = atto_call_dynamic(&g, argv[3], number(argv[4]), number(argv[5]), &out);
    if (rc) fprintf(stderr, "native status %d\n", rc);
    else printf("%" PRId64 "\n", out);
    return rc;
}
