#define _POSIX_C_SOURCE 200809L
#include "atto/native/abi.h"
#include <errno.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zstd.h>

/* Trusted, stable, private working directory. One process-local connection
   slot. Handles stay internal and never cross the ABI or survive unload. */
#define DB_FILE "events.db"
#define MAX_LENGTH 1048576
typedef uint64_t connection_handle;
static struct { sqlite3 *db; uint64_t generation; } slot;
static atomic_flag busy = ATOMIC_FLAG_INIT;

static int private_store(int create) {
    struct stat st;
    if (stat(".", &st) || st.st_uid != geteuid() || (st.st_mode & 07777) != 0700)
        return 0;
    if (lstat(DB_FILE, &st)) return create && errno == ENOENT;
    return S_ISREG(st.st_mode) && st.st_uid == geteuid() && st.st_nlink == 1;
}

/* All handle operations run under busy. Exhaustion retires the slot. */
static connection_handle acquire(int create) {
    if (slot.db || slot.generation == UINT64_MAX || !private_store(create)) return 0;
    sqlite3 *db = NULL;
    int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_NOFOLLOW;
    if (create) flags |= SQLITE_OPEN_CREATE;
    if (sqlite3_open_v2(DB_FILE, &db, flags, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return 0;
    }
    sqlite3_limit(db, SQLITE_LIMIT_LENGTH, 2 * MAX_LENGTH);
    slot.db = db;
    return ++slot.generation;
}

static sqlite3 *resolve(connection_handle handle) {
    return handle && handle == slot.generation ? slot.db : NULL;
}

static int release(connection_handle handle) {
    sqlite3 *db = resolve(handle);
    if (!db || sqlite3_close(db) != SQLITE_OK) return 0;
    slot.db = NULL;
    return 1;
}

static unsigned char pattern(size_t i) {
    return (unsigned char)(i ^ (i >> 8));
}

static int verify(connection_handle handle, int64_t id, size_t n) {
    sqlite3 *db = resolve(handle);
    if (!db || id < 1 || !n || n > MAX_LENGTH) return 0;
    sqlite3_stmt *stmt = NULL;
    unsigned char *decoded = NULL;
    int ok = 0;
    if (sqlite3_prepare_v2(db, "SELECT data FROM events WHERE id=?", -1, &stmt, NULL)
            != SQLITE_OK || sqlite3_bind_int64(stmt, 1, id) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_ROW || sqlite3_column_type(stmt, 0) != SQLITE_BLOB)
        goto done;
    const void *blob = sqlite3_column_blob(stmt, 0);
    int size = sqlite3_column_bytes(stmt, 0);
    if (!blob || size <= 0 || (size_t)size > ZSTD_compressBound(n) ||
        ZSTD_findFrameCompressedSize(blob, (size_t)size) != (size_t)size) goto done;
    decoded = malloc(n);
    if (!decoded || ZSTD_decompress(decoded, n, blob, (size_t)size) != n) goto done;
    for (size_t i = 0; i < n; ++i) if (decoded[i] != pattern(i)) goto done;
    ok = sqlite3_step(stmt) == SQLITE_DONE;
done:
    free(decoded);
    return sqlite3_finalize(stmt) == SQLITE_OK && ok;
}

static int64_t append(connection_handle handle, size_t n, int level) {
    sqlite3 *db = resolve(handle);
    if (!db || !n || n > MAX_LENGTH || level < 1 || level > 9) return 0;
    size_t cap = ZSTD_compressBound(n);
    if (ZSTD_isError(cap) || cap > 2 * MAX_LENGTH) return 0;
    unsigned char *plain = malloc(n), *packed = malloc(cap);
    sqlite3_stmt *stmt = NULL;
    int64_t committed = 0;
    if (!plain || !packed) goto done;
    for (size_t i = 0; i < n; ++i) plain[i] = pattern(i);
    size_t size = ZSTD_compress(packed, cap, plain, n, level);
    if (ZSTD_isError(size) || size > cap) goto done;
    if (sqlite3_exec(db, "BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS events("
                         "id INTEGER PRIMARY KEY AUTOINCREMENT,data BLOB NOT NULL)",
                     NULL, NULL, NULL) != SQLITE_OK) goto done;
    if (sqlite3_prepare_v2(db,"INSERT INTO events(data) VALUES(?)",-1,&stmt,NULL)
            != SQLITE_OK ||
        sqlite3_bind_blob(stmt,1,packed,(int)size,SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_DONE) goto done;
    int rc = sqlite3_finalize(stmt);
    stmt = NULL;
    int64_t id = sqlite3_last_insert_rowid(db);
    if (rc == SQLITE_OK && verify(handle, id, n) &&
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK)
        committed = id;
done:
    sqlite3_finalize(stmt);
    if (!sqlite3_get_autocommit(db)) {
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        committed = 0;
    }
    free(packed);
    free(plain);
    return committed;
}

static int32_t run(int write, int64_t a, int64_t b, int64_t *out) {
    if (!out || a < 1 || b < 1 || (write ? a > MAX_LENGTH || b > 9 : b > MAX_LENGTH))
        return 1;
    if (atomic_flag_test_and_set(&busy)) return 1;
    connection_handle handle = acquire(write);
    int64_t value = 0;
    if (handle) {
        if (write) value = append(handle, (size_t)a, (int)b);
        else if (verify(handle, a, (size_t)b)) value = b;
        if (!release(handle)) value = 0;
    }
    atomic_flag_clear(&busy);
    if (!value) return 1;
    *out = value;
    return 0;
}
static int32_t append_blocking(int64_t n, int64_t level, int64_t *out) {
    return run(1, n, level, out);
}
static int32_t verify_blocking(int64_t id, int64_t n, int64_t *out) {
    return run(0, id, n, out);
}
static const atto_export_v1 exports[] = {
    {"append_blocking", ATTO_DEP_I64_I64_TO_I64, 0, append_blocking},
    {"verify_blocking", ATTO_DEP_I64_I64_TO_I64, 0, verify_blocking}
};
static const atto_module_v1 descriptor = {1,0,sizeof descriptor,2,"archive_store",exports};
const atto_module_v1 *atto_dep_query_v1(void) { return &descriptor; }
