#include "../examples/archive/persistent.c"
#include <assert.h>
#include <fcntl.h>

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
    assert(!slot.db && sqlite3_shutdown() == SQLITE_OK && sqlite3_memory_used() == 0);
    assert(link(DB_FILE,"other") == 0 && APPEND(42,1) == ATTO_CALL_ERROR);
    assert(unlink("other") == 0);
    slot.generation = UINT64_MAX;
    assert(APPEND(1,1) == ATTO_CALL_ERROR);
    assert(unlink(DB_FILE) == 0 && fchdir(origin) == 0 && close(origin) == 0);
    assert(rmdir(path) == 0);
}
