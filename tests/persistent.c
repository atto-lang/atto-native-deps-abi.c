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

static void session_cases(atto_grant_v1 grant) {
    uint8_t frame[13] = {0};
    int64_t result = -1;
#define SESSION(op, length) (frame[0] = (op), atto_call_bytes(&grant, "session_blocking", \
                            &(atto_bytes_v1){frame, (length)}, &result))
    grant.profile = ATTO_TENANT;
    assert(SESSION(1,1) == ATTO_DENIED && !slot.db);
    grant.profile = ATTO_REGULAR;
    assert(SESSION(1,0) == ATTO_CALL_ERROR);
    assert(SESSION(1,2) == ATTO_CALL_ERROR);
    assert(SESSION(4,1) == ATTO_CALL_ERROR);
    assert(SESSION(2,1) == ATTO_CALL_ERROR && result == -1);
    assert(SESSION(1,1) == ATTO_OK && result == 1);
    connection_handle first = session_handle;
    sqlite3 *db = resolve(first);
    assert(db && SESSION(1,1) == ATTO_CALL_ERROR);
    assert(SESSION(4,2) == ATTO_CALL_ERROR);
    assert(SESSION(255,1) == ATTO_CALL_ERROR);
    assert(SESSION(3,8) == ATTO_CALL_ERROR);
    assert(SESSION(3,9) == ATTO_CALL_ERROR);
    assert(!atomic_flag_test_and_set(&busy));
    assert(SESSION(2,1) == ATTO_CALL_ERROR);
    assert(SESSION(4,1) == ATTO_CALL_ERROR);
    atomic_flag_clear(&busy);
    assert(append_blocking(8,1,&result) != 0);
    assert(append_bytes_blocking(&(atto_bytes_v1){NULL,0},&result) != 0);
    assert(session_handle == first && resolve(first) == db);
    frame[1] = 255;
    frame[2] = 0;
    frame[3] = 128;
    frame[4] = 9;
    assert(SESSION(2,5) == ATTO_OK && result > 0);
    uint64_t row = (uint64_t)result;
    memset(frame, 0, sizeof frame);
    for (unsigned i = 0; i < 8; ++i) frame[1+i] = (uint8_t)(row >> (8*i));
    assert(SESSION(3,13) == ATTO_CALL_ERROR && result == (int64_t)row);
    frame[9] = 255;
    frame[11] = 128;
    frame[12] = 9;
    assert(SESSION(3,13) == ATTO_OK && result == 4);
    assert(session_handle == first && resolve(first) == db);
    assert(SESSION(4,1) == ATTO_OK && result == 1 && !slot.db && !session_handle);
    assert(SESSION(4,1) == ATTO_CALL_ERROR);
    assert(SESSION(3,13) == ATTO_CALL_ERROR);
    assert(SESSION(1,1) == ATTO_OK && session_handle != first);
    assert(!resolve(first) && !release(first));
    assert(SESSION(3,13) == ATTO_OK && result == 4);
    assert(SESSION(2,1) == ATTO_OK && result > 0);
    row = (uint64_t)result;
    for (unsigned i = 0; i < 8; ++i) frame[1+i] = (uint8_t)(row >> (8*i));
    assert(SESSION(3,9) == ATTO_OK && result == 0);
    assert(SESSION(4,1) == ATTO_OK && result == 1);
#undef SESSION
}

static void write_id(uint8_t *dest, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) dest[i] = (uint8_t)(value >> (8*i));
}

static void prepared_cases(atto_grant_v1 grant) {
    uint8_t frame[21] = {0};
    int64_t result = -1;
#define QUERY(op, length) (frame[0] = (op), atto_call_bytes(&grant, "session_blocking", \
                           &(atto_bytes_v1){frame, (length)}, &result))
    assert(QUERY(8,1) == ATTO_OK && result == 1 && !slot.db && !prepared.stmt);
    assert(QUERY(8,2) == ATTO_CALL_ERROR);
    assert(QUERY(5,1) == ATTO_CALL_ERROR && !prepared.stmt);
    assert(QUERY(1,1) == ATTO_OK);
    sqlite3 *db = resolve(session_handle);
    assert(sqlite3_exec(db, "DROP TABLE events", NULL, NULL, NULL) == SQLITE_OK);
    assert(QUERY(5,2) == ATTO_CALL_ERROR);
    assert(QUERY(5,1) == ATTO_OK && result > 0);
    uint64_t generation = (uint64_t)result;
    sqlite3_stmt *stmt = prepared.stmt;
    assert(stmt && prepared.parent == session_handle);
    assert(QUERY(5,1) == ATTO_CALL_ERROR && QUERY(4,1) == ATTO_CALL_ERROR);
    assert(QUERY(6,16) == ATTO_CALL_ERROR && QUERY(7,8) == ATTO_CALL_ERROR);
    assert(QUERY(7,10) == ATTO_CALL_ERROR && result == (int64_t)generation);
    frame[1] = 255;
    frame[3] = 128;
    assert(QUERY(2,5) == ATTO_OK && result > 0);
    uint64_t row = (uint64_t)result;
    write_id(frame+1,generation);
    write_id(frame+9,row);
    frame[17] = 255;
    frame[19] = 128;
    assert(QUERY(6,21) == ATTO_OK && result == 4);
    assert(prepared.stmt == stmt && !sqlite3_stmt_busy(stmt));
    /* Without a fresh bind, the statement must see no row. */
    assert(sqlite3_step(stmt) == SQLITE_DONE && sqlite3_reset(stmt) == SQLITE_OK);
    frame[20] ^= 1;
    assert(QUERY(6,21) == ATTO_CALL_ERROR && result == 4 && !sqlite3_stmt_busy(stmt));
    assert(sqlite3_step(stmt) == SQLITE_DONE && sqlite3_reset(stmt) == SQLITE_OK);
    frame[20] ^= 1;
    write_id(frame+9,0);
    assert(QUERY(6,21) == ATTO_CALL_ERROR);
    write_id(frame+9,UINT64_MAX);
    assert(QUERY(6,21) == ATTO_CALL_ERROR);
    write_id(frame+9,row+1);
    assert(QUERY(6,21) == ATTO_CALL_ERROR && !sqlite3_stmt_busy(stmt));
    write_id(frame+9,row);
    assert(QUERY(6,21) == ATTO_OK && result == 4);
    /* An actual sqlite3_step failure must reset cleanly. Automatic
       reprepare on the same handle succeeds after schema recovery. */
    assert(sqlite3_exec(db, "ALTER TABLE events RENAME TO hidden_events",
                        NULL,NULL,NULL) == SQLITE_OK);
    assert(QUERY(6,21) == ATTO_CALL_ERROR && !sqlite3_stmt_busy(stmt));
    assert(sqlite3_exec(db, "ALTER TABLE hidden_events RENAME TO events",
                        NULL,NULL,NULL) == SQLITE_OK);
    assert(QUERY(6,21) == ATTO_OK && result == 4 && prepared.stmt == stmt);
    assert(QUERY(2,1) == ATTO_OK && result > 0);
    write_id(frame+9,(uint64_t)result);
    assert(QUERY(6,17) == ATTO_OK && result == 0);
    assert(QUERY(7,9) == ATTO_OK && result == 1 && !prepared.stmt);
    assert(QUERY(7,9) == ATTO_CALL_ERROR && QUERY(6,17) == ATTO_CALL_ERROR);
    assert(QUERY(5,1) == ATTO_OK && result > (int64_t)generation);
    uint64_t next = (uint64_t)result;
    assert(QUERY(7,9) == ATTO_CALL_ERROR && QUERY(6,17) == ATTO_CALL_ERROR);
    write_id(frame+1,next);
    assert(QUERY(6,17) == ATTO_OK);
    assert(QUERY(7,9) == ATTO_OK && QUERY(4,1) == ATTO_OK);
    assert(QUERY(1,1) == ATTO_OK && QUERY(5,1) == ATTO_OK && result > (int64_t)next);
    assert(QUERY(7,9) == ATTO_CALL_ERROR && QUERY(6,17) == ATTO_CALL_ERROR);
    close_session();
    assert(!prepared.stmt && !session_handle && !slot.db);
    prepared.generation = INT64_MAX - 1;
    assert(QUERY(1,1) == ATTO_OK && QUERY(5,1) == ATTO_OK && result == INT64_MAX);
    write_id(frame+1,INT64_MAX);
    assert(QUERY(6,17) == ATTO_OK && QUERY(7,9) == ATTO_OK);
    assert(QUERY(5,1) == ATTO_CALL_ERROR && QUERY(4,1) == ATTO_OK);
#undef QUERY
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
    session_cases(grant);
    assert(VERIFY(1,4096) == ATTO_OK);
    prepared_cases(grant);
    assert(!slot.db && sqlite3_shutdown() == SQLITE_OK && sqlite3_memory_used() == 0);
    assert(link(DB_FILE,"other") == 0 && APPEND(42,1) == ATTO_CALL_ERROR);
    assert(unlink("other") == 0);
    slot.generation = UINT64_MAX;
    assert(APPEND(1,1) == ATTO_CALL_ERROR);
    assert(unlink(DB_FILE) == 0 && fchdir(origin) == 0 && close(origin) == 0);
    assert(rmdir(path) == 0);
}
