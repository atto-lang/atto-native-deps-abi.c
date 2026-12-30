#include "../examples/archive/persistent.c"
#include <assert.h>
#include <fcntl.h>

static void byte_cases(atto_grant_v1 grant) {
    int64_t result = -77;
    atto_bytes_v1 input = {NULL,0};
    uint8_t frame[13] = {0};
    atto_bytes_v1 request = {frame,8};
#define PUT() atto_call_bytes(&grant,"append_bytes_blocking",&input,&result)
#define GET() atto_call_bytes(&grant,"verify_bytes_blocking",&request,&result)
    grant.profile = ATTO_TENANT;
    assert(PUT() == ATTO_DENIED && GET() == ATTO_DENIED && result == -77);
    grant.profile = ATTO_REGULAR;
    assert(!atomic_flag_test_and_set(&busy));
    assert(PUT() == ATTO_CALL_ERROR);
    connection_handle active = acquire(0);
    assert(active);
    /* Force a multi-byte ID so that byte order and shifts are observable. */
    assert(sqlite3_exec(resolve(active), "UPDATE sqlite_sequence SET seq=4294967296 WHERE name='events'",
                        NULL,NULL,NULL) == SQLITE_OK);
    assert(release(active));
    atomic_flag_clear(&busy);
    assert(PUT() == ATTO_OK && result == INT64_C(4294967297) && !slot.db);
    frame[0] = frame[4] = 1;
    assert(GET() == ATTO_OK && result == 0 && !slot.db);
    request.length = 7;
    assert(GET() == ATTO_CALL_ERROR && result == 0);
    request.length = 8;
    frame[0] = frame[4] = 0;
    assert(GET() == ATTO_CALL_ERROR);
    frame[7] = 128;
    assert(GET() == ATTO_CALL_ERROR);
    frame[7] = 0;
    frame[0] = 2;
    frame[4] = 1;
    frame[9] = 255;
    frame[10] = 128;
    frame[11] = 7;
    request.length = sizeof frame;
    input = (atto_bytes_v1){frame+8, sizeof frame-8};
    assert(PUT() == ATTO_OK && result == INT64_C(4294967298) && !slot.db);
    assert(GET() == ATTO_OK && result == 5 && !slot.db);
    frame[12] ^= 1;
    assert(GET() == ATTO_CALL_ERROR && result == 5 && !slot.db);
    frame[12] ^= 1;
    --request.length;
    assert(GET() == ATTO_CALL_ERROR && result == 5);
    uint8_t *large = calloc(1, MAX_LENGTH+9);
    assert(large);
    large[0] = 3;
    large[4] = 1;
    large[MAX_LENGTH+7] = 255;
    request = (atto_bytes_v1){large, MAX_LENGTH+9};
    input = (atto_bytes_v1){large+8, MAX_LENGTH+1};
    assert(PUT() == ATTO_CALL_ERROR && GET() == ATTO_CALL_ERROR && result == 5);
    --request.length;
    --input.length;
    assert(PUT() == ATTO_OK && result == INT64_C(4294967299));
    assert(GET() == ATTO_OK && result == MAX_LENGTH);
    large[MAX_LENGTH+7] = 0;
    assert(GET() == ATTO_CALL_ERROR && result == MAX_LENGTH);
    free(large);
#undef GET
#undef PUT
}

int main(void) {
    int origin = open(".", O_RDONLY | O_DIRECTORY);
    char path[] = "/tmp/atto-archive-XXXXXX";
    assert(origin >= 0 && mkdtemp(path) && chdir(path) == 0);
    atto_grant_v1 grant = {ATTO_TENANT,1,"archive_store",-1,atto_dep_query_v1};
    int64_t result = -1;
#define APPEND(n, level) atto_call_static(&grant,"append_blocking",n,level,&result)
#define VERIFY(id, n) atto_call_static(&grant,"verify_blocking",id,n,&result)
    assert(APPEND(10,1) == ATTO_DENIED && result == -1);
    grant.profile = ATTO_REGULAR;
    assert(VERIFY(1,10) == ATTO_CALL_ERROR);
    assert(APPEND(0,1) == ATTO_CALL_ERROR);
    assert(APPEND(MAX_LENGTH+1,1) == ATTO_CALL_ERROR);
    assert(APPEND(1,10) == ATTO_CALL_ERROR);
    assert(chmod(".",0755) == 0 && APPEND(10,1) == ATTO_CALL_ERROR);
    assert(chmod(".",0700) == 0 && access(DB_FILE,F_OK) != 0);
    assert(symlink("other", DB_FILE) == 0);
    assert(APPEND(10,1) == ATTO_CALL_ERROR && access("other",F_OK) != 0);
    assert(unlink(DB_FILE) == 0);
    assert(APPEND(4096,3) == ATTO_OK && result == 1 && !slot.db);
    assert(APPEND(8193,5) == ATTO_OK && result == 2 && !slot.db);
    assert(VERIFY(1,4096) == ATTO_OK && result == 4096);
    assert(VERIFY(2,8193) == ATTO_OK && result == 8193);
    assert(VERIFY(2,8194) == ATTO_CALL_ERROR && result == 8193);

    assert(!atomic_flag_test_and_set(&busy));
    assert(APPEND(1,1) == ATTO_CALL_ERROR);
    connection_handle old = acquire(0);
    assert(old && !acquire(1) && release(old) && !release(old));
    connection_handle active = acquire(0);
    assert(active && active != old && !resolve(old) && !release(old));
    assert(!append(old,10,1) && !verify(old,1,4096));
    assert(append(active,10,1) == 3 && verify(active,3,10));
    sqlite3 *db = resolve(active);
    assert(sqlite3_exec(db,"CREATE TRIGGER damaged AFTER INSERT ON events BEGIN "
                           "UPDATE events SET data=zeroblob(7) WHERE id=new.id; END",
                        NULL,NULL,NULL) == SQLITE_OK);
    assert(!append(active,55,1) && sqlite3_get_autocommit(db));
    assert(sqlite3_exec(db,"DROP TRIGGER damaged",NULL,NULL,NULL) == SQLITE_OK);
    assert(append(active,55,1) == 4 && verify(active,4,55));
    assert(sqlite3_exec(db,"UPDATE events SET data=zeroblob(7) WHERE id=2",
                        NULL,NULL,NULL) == SQLITE_OK);
    assert(release(active));
    atomic_flag_clear(&busy);
    assert(VERIFY(2,8193) == ATTO_CALL_ERROR);
    assert(VERIFY(1,4096) == ATTO_OK);
    byte_cases(grant);
    assert(VERIFY(1,4096) == ATTO_OK);
    assert(!slot.db && sqlite3_shutdown() == SQLITE_OK && sqlite3_memory_used() == 0);
    assert(link(DB_FILE,"other") == 0 && APPEND(42,1) == ATTO_CALL_ERROR);
    assert(unlink("other") == 0);
    slot.generation = UINT64_MAX;
    assert(APPEND(1,1) == ATTO_CALL_ERROR);
    assert(unlink(DB_FILE) == 0 && fchdir(origin) == 0 && close(origin) == 0);
    assert(rmdir(path) == 0);
}
