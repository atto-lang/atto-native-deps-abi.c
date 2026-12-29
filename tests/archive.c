#include <assert.h>
#define ARCHIVE_TEST
static int fail_after_insert, corrupt_row, rollbacks;
#include "../examples/archive/archive.c"

int main(void) {
    atto_grant_v1 grant = {ATTO_TENANT,1,"archive",-1,atto_dep_query_v1};
    int64_t result = -1;
#define RUN(n, level) atto_call_static(&grant,"roundtrip_blocking",n,level,&result)
    assert(RUN(4096,3) == ATTO_DENIED && result == -1);
    grant.profile = ATTO_REGULAR;
    assert(RUN(0,1) == ATTO_CALL_ERROR);
    assert(RUN(1048577,1) == ATTO_CALL_ERROR);
    assert(RUN(1,10) == ATTO_CALL_ERROR);
    fail_after_insert = 1;
    assert(RUN(2048,2) == ATTO_CALL_ERROR && result == -1 && rollbacks == 1);
    fail_after_insert = 0;
    corrupt_row = 1;
    assert(RUN(4096,3) == ATTO_CALL_ERROR && result == -1 && rollbacks == 2);
    corrupt_row = 0;
    for (int n = 1; n <= 1048576; n *= 2) {
        assert(RUN(n,3) == ATTO_OK && result == n);
    }
    assert(sqlite3_shutdown() == SQLITE_OK && sqlite3_memory_used() == 0);
}
