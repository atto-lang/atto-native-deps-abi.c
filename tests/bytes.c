#define _GNU_SOURCE
#include "atto/native/abi.h"
#include <assert.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef ATTO_TENANT_ONLY
static atto_bytes_module_v1 malformed;
static const atto_module_v1 *bad_query(void) { return &malformed.base; }
static int32_t fail(const atto_bytes_v1 *view, int64_t *out) {
    (void)view;
    *out = 100;
    return 1;
}
#endif

int main(void) {
    atto_grant_v1 g = {ATTO_REGULAR,1,"bytes",-1,0};
    uint8_t data[] = {0, 255, 1, 0};
    atto_bytes_v1 view = {data, sizeof data};
    int64_t out = 71;
#define CALL() atto_call_bytes(&g,"sum",&view,&out)
#ifdef ATTO_TENANT_ONLY
    assert(CALL() == ATTO_DENIED && out == 71);
#else
    g.linked = atto_dep_query_v1;
    assert(CALL() == ATTO_OK && out == 256);
    assert(atto_call_static(&g,"sum",1,2,&out) == ATTO_MISSING);
    view = (atto_bytes_v1){0,0};
    assert(CALL() == ATTO_OK && out == 0);
    view.length = 1;
    assert(CALL() == ATTO_INVALID);
    view = (atto_bytes_v1){data, ATTO_DEP_BYTES_LIMIT + 1};
    assert(CALL() == ATTO_INVALID);
    view.length = sizeof data;
    malformed = *(const atto_bytes_module_v1 *)atto_dep_query_v1();
    g.linked = bad_query;
    const atto_bytes_export_v1 duplicates[] = {{"sum",fail},{"sum",fail}};
    malformed.byte_exports = duplicates;
    malformed.byte_count = 2;
    assert(CALL() == ATTO_BAD_ABI);
    malformed.byte_count = 1;
    assert(CALL() == ATTO_CALL_ERROR && out == 0);
    g.linked = 0;
    g.fd = memfd_create("bytes", MFD_ALLOW_SEALING);
    int src = open("build/bytes.so", O_RDONLY);
    assert(src >= 0 && g.fd >= 0);
    char buf[4096];
    ssize_t n;
    while ((n = read(src,buf,sizeof buf)) > 0) assert(write(g.fd,buf,n) == n);
    assert(n == 0);
    close(src);
    assert(CALL() == ATTO_DENIED);
    assert(!fcntl(g.fd,F_ADD_SEALS,F_SEAL_SEAL|F_SEAL_GROW|F_SEAL_WRITE|F_SEAL_SHRINK));
    g.profile = ATTO_TENANT;
    assert(CALL() == ATTO_DENIED);
    g.profile = ATTO_REGULAR;
    assert(CALL() == ATTO_OK && out == 256);
    close(g.fd);
#endif
    return 0;
}
