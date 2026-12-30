#include <assert.h>
#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

/* Wrap only the adapter's calls. SQLite and zstd run their real code. */
enum fault {
    NONE, OPEN, INSERT_PREPARE, BIND, INSERT_FINALIZE, SELECT_PREPARE,
    CORRUPT_ROW, SELECT_FINALIZE, COMMIT
};
static enum fault inject;
static int fail_alloc, allocations, open_attempts, closed, rollbacks, finalized;
static void *live[3];

static void *tracked_alloc(size_t size) {
    assert(allocations < 3);
    if (++allocations == fail_alloc) return NULL;
    void *p = malloc(size);
    assert(p && !live[allocations - 1]);
    return live[allocations - 1] = p;
}

static void tracked_free(void *p) {
    if (!p) return;
    for (int i = 0; i < 3; ++i) {
        if (live[i] == p) {
            live[i] = NULL;
            free(p);
            return;
        }
    }
    assert(0 && "unknown or duplicate free");
}

static int tracked_open(const char *name, sqlite3 **db) {
    ++open_attempts;
    int rc = sqlite3_open(inject == OPEN ? "/dev/null/unopenable" : name, db);
    if (inject == OPEN) assert(rc != SQLITE_OK && *db);
    return rc;
}

static int tracked_autocommit(sqlite3 *db) {
    assert(inject != OPEN);
    return sqlite3_get_autocommit(db);
}

static int tracked_close(sqlite3 *db) {
    int rc = sqlite3_close(db);
    assert(rc == SQLITE_OK);
    ++closed;
    return rc;
}

static int tracked_prepare(sqlite3 *db, const char *sql, int size,
                           sqlite3_stmt **stmt, const char **tail) {
    if (inject == CORRUPT_ROW && finalized == 1)
        assert(sqlite3_exec(db, "UPDATE payload SET data=zeroblob(length(data))",
                            NULL, NULL, NULL) == SQLITE_OK);
    if ((inject == INSERT_PREPARE && finalized == 0) ||
        (inject == SELECT_PREPARE && finalized == 1))
        sql = "SELECT * FROM missing_table";
    return sqlite3_prepare_v2(db, sql, size, stmt, tail);
}

static int tracked_bind(sqlite3_stmt *stmt, int index, const void *buf,
                        int size, void (*destroy)(void *)) {
    assert(buf == live[1] && destroy == SQLITE_STATIC);
    return sqlite3_bind_blob(stmt, inject == BIND ? 2 : index, buf, size, destroy);
}

static int tracked_finalize(sqlite3_stmt *stmt) {
    assert(live[1]); /* The borrowed blob must still be live. */
    int rc = sqlite3_finalize(stmt);
    ++finalized;
    /* Even when finalize reports an error, it has consumed the statement. */
    if ((inject == INSERT_FINALIZE && finalized == 1) ||
        (inject == SELECT_FINALIZE && finalized == 2)) return 1;
    return rc;
}

static int tracked_exec(sqlite3 *db, const char *sql, int (*callback)(void *,int,char **,char **),
                        void *context, char **error) {
    if (inject == COMMIT && !strcmp(sql, "COMMIT")) sql = "RELEASE missing_savepoint";
    int rc = sqlite3_exec(db, sql, callback, context, error);
    if (!strcmp(sql, "ROLLBACK")) {
        assert(rc == SQLITE_OK && sqlite3_get_autocommit(db));
        ++rollbacks;
    }
    return rc;
}

#define malloc tracked_alloc
#define free tracked_free
#define sqlite3_open tracked_open
#define sqlite3_get_autocommit tracked_autocommit
#define sqlite3_close tracked_close
#define sqlite3_prepare_v2 tracked_prepare
#define sqlite3_bind_blob tracked_bind
#define sqlite3_finalize tracked_finalize
#define sqlite3_exec tracked_exec
#include "../examples/archive/archive.c"

static void check(const atto_grant_v1 *grant, int n, int level, int expected,
                  int statements, int rollback) {
    allocations = open_attempts = closed = rollbacks = finalized = 0;
    int64_t result = -1;
    int status = atto_call_static(grant, "roundtrip_blocking", n, level, &result);
    assert(status == expected && result == (expected == ATTO_OK ? n : -1));
    assert(!live[0] && !live[1] && !live[2]);
    assert(open_attempts == closed && finalized == statements && rollbacks == rollback);
    if (fail_alloc) assert(allocations == fail_alloc && !open_attempts);
    else if (inject != NONE || expected == ATTO_OK) assert(open_attempts == 1);
    else assert(!allocations && !open_attempts);
}

int main(void) {
    atto_grant_v1 grant = {ATTO_TENANT,1,"archive",-1,atto_dep_query_v1};
    check(&grant, 4096, 3, ATTO_DENIED, 0, 0);
    grant.profile = ATTO_REGULAR;
    check(&grant, 0, 1, ATTO_CALL_ERROR, 0, 0);
    check(&grant, 1048577, 1, ATTO_CALL_ERROR, 0, 0);
    check(&grant, 1, 10, ATTO_CALL_ERROR, 0, 0);
    for (fail_alloc = 1; fail_alloc <= 3; ++fail_alloc)
        check(&grant, 4096, 3, ATTO_CALL_ERROR, 0, 0);
    fail_alloc = 0;
    const int expected_finalized[] = {
        [OPEN] = 0, [INSERT_PREPARE] = 0, [BIND] = 1, [INSERT_FINALIZE] = 1,
        [SELECT_PREPARE] = 1, [CORRUPT_ROW] = 2, [SELECT_FINALIZE] = 2, [COMMIT] = 2
    };
    for (inject = OPEN; inject <= COMMIT; ++inject)
        check(&grant, 4096, 3, ATTO_CALL_ERROR, expected_finalized[inject], inject != OPEN);
    inject = NONE;
    for (int n = 1; n <= 1048576; n *= 2) check(&grant, n, 3, ATTO_OK, 2, 0);
    assert(sqlite3_shutdown() == SQLITE_OK && sqlite3_memory_used() == 0);
}
