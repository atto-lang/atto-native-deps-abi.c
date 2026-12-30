#define _POSIX_C_SOURCE 200809L
#include "atto/native/abi.h"
#include <errno.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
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
/* Only the session export owns this handle. The host must close it before
   unloading the module. A successful close invalidates the generation. */
static connection_handle session_handle;
#define CREATE_EVENTS "CREATE TABLE IF NOT EXISTS events(" \
                      "id INTEGER PRIMARY KEY AUTOINCREMENT,data BLOB NOT NULL)"
#define VERIFY_SQL "SELECT data FROM events WHERE id=?"

/* One module load per worker. Never reset this counter on parent close. */
static struct {
    sqlite3_stmt *stmt;
    connection_handle parent;
    int64_t generation;
} prepared;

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

/* NULL expected selects the scalar pattern. Byte verification always
   passes a non-null pointer, including for a zero-length payload. */
static int verify_row(sqlite3_stmt *stmt, int64_t id, const uint8_t *expected, size_t n) {
    if (id < 1 || n > MAX_LENGTH) return 0;
    unsigned char *decoded = NULL;
    int ok = 0;
    if (sqlite3_bind_int64(stmt, 1, id) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_ROW || sqlite3_column_type(stmt, 0) != SQLITE_BLOB)
        goto done;
    const void *blob = sqlite3_column_blob(stmt, 0);
    int size = sqlite3_column_bytes(stmt, 0);
    if (!blob || size <= 0 || (size_t)size > ZSTD_compressBound(n) ||
        ZSTD_findFrameCompressedSize(blob, (size_t)size) != (size_t)size) goto done;
    decoded = malloc(n ? n : 1);
    if (!decoded || ZSTD_decompress(decoded, n, blob, (size_t)size) != n) goto done;
    if (expected) {
        if (n && memcmp(decoded, expected, n) != 0) goto done;
    } else {
        for (size_t i = 0; i < n; ++i) if (decoded[i] != pattern(i)) goto done;
    }
    ok = sqlite3_step(stmt) == SQLITE_DONE;
done:
    free(decoded);
    return ok;
}

static int verify_payload(connection_handle handle, int64_t id,
                          const uint8_t *expected, size_t n) {
    sqlite3 *db = resolve(handle);
    if (!db || id < 1 || n > MAX_LENGTH) return 0;
    sqlite3_stmt *stmt = NULL;
    int ok = sqlite3_prepare_v2(db, VERIFY_SQL, -1, &stmt, NULL) == SQLITE_OK &&
             verify_row(stmt, id, expected, n);
    return sqlite3_finalize(stmt) == SQLITE_OK && ok;
}

static int verify(connection_handle handle, int64_t id, size_t n) {
    return n && verify_payload(handle, id, NULL, n);
}

static int64_t append_payload(connection_handle handle, const uint8_t *plain,
                              size_t n, int level) {
    sqlite3 *db = resolve(handle);
    if (!db || !plain || n > MAX_LENGTH || level < 1 || level > 9) return 0;
    size_t cap = ZSTD_compressBound(n);
    if (ZSTD_isError(cap) || cap > 2 * MAX_LENGTH) return 0;
    unsigned char *packed = malloc(cap);
    sqlite3_stmt *stmt = NULL;
    int64_t committed = 0;
    if (!packed) goto done;
    size_t size = ZSTD_compress(packed, cap, plain, n, level);
    if (ZSTD_isError(size) || size > cap) goto done;
    if (sqlite3_exec(db, "BEGIN IMMEDIATE; " CREATE_EVENTS,
                     NULL, NULL, NULL) != SQLITE_OK) goto done;
    if (sqlite3_prepare_v2(db,"INSERT INTO events(data) VALUES(?)",-1,&stmt,NULL)
            != SQLITE_OK ||
        sqlite3_bind_blob(stmt,1,packed,(int)size,SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_DONE) goto done;
    int rc = sqlite3_finalize(stmt);
    stmt = NULL;
    int64_t id = sqlite3_last_insert_rowid(db);
    if (rc == SQLITE_OK && verify_payload(handle, id, plain, n) &&
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK)
        committed = id;
done:
    sqlite3_finalize(stmt);
    if (!sqlite3_get_autocommit(db)) {
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        committed = 0;
    }
    free(packed);
    return committed;
}

static int64_t append(connection_handle handle, size_t n, int level) {
    if (!resolve(handle) || !n || n > MAX_LENGTH || level < 1 || level > 9) return 0;
    unsigned char *plain = malloc(n);
    if (!plain) return 0;
    for (size_t i = 0; i < n; ++i) plain[i] = pattern(i);
    int64_t id = append_payload(handle, plain, n, level);
    free(plain);
    return id;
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
static uint64_t read_le64(const uint8_t *data) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) value |= (uint64_t)data[i] << (8 * i);
    return value;
}

/* Byte inputs are borrowed for this invocation only. The row ID prefix
   is always little endian, independent of pointer alignment or target. */
static int32_t run_bytes(int write, int persistent, const atto_bytes_v1 *view, int64_t *out) {
    const size_t prefix = write ? 0 : 8;
    if (!out || !view || view->length < prefix || view->length > MAX_LENGTH + prefix ||
        (view->length && !view->data)) return 1;
    uint64_t id = 0;
    if (!write) {
        id = read_le64(view->data);
        if (!id || id > INT64_MAX) return 1;
    }
    size_t n = (size_t)view->length - prefix;
    const uint8_t *bytes = n ? view->data + prefix : (const uint8_t *)"";
    if (atomic_flag_test_and_set(&busy)) return 1;
    connection_handle handle = persistent ? session_handle : acquire(write);
    int64_t result = -1;
    sqlite3 *db = resolve(handle);
    if (db && (!persistent || (private_store(0) && sqlite3_get_autocommit(db)))) {
        if (write) {
            int64_t row = append_payload(handle, bytes, n, 3);
            if (row > 0) result = row;
        } else if (verify_payload(handle, (int64_t)id, bytes, n)) {
            result = (int64_t)n;
        }
        if (!persistent && !release(handle)) result = -1;
    }
    atomic_flag_clear(&busy);
    if (result < 0) return 1;
    *out = result;
    return 0;
}

static int32_t append_bytes_blocking(const atto_bytes_v1 *view, int64_t *out) {
    return run_bytes(1, 0, view, out);
}
static int32_t verify_bytes_blocking(const atto_bytes_v1 *view, int64_t *out) {
    return run_bytes(0, 0, view, out);
}
/* Finalization consumes a statement even when reporting a prior SQL error. */
static int finalize_child(void) {
    sqlite3_stmt *stmt = prepared.stmt;
    prepared.stmt = NULL;
    prepared.parent = 0;
    return stmt && sqlite3_finalize(stmt) == SQLITE_OK;
}

static int64_t prepare_child(sqlite3 *db) {
    if (prepared.stmt || prepared.generation == INT64_MAX ||
        sqlite3_exec(db, CREATE_EVENTS, NULL, NULL, NULL) != SQLITE_OK) return -1;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, VERIFY_SQL, -1, &stmt, NULL) != SQLITE_OK || !stmt) {
        sqlite3_finalize(stmt);
        return -1;
    }
    prepared.stmt = stmt;
    prepared.parent = session_handle;
    return ++prepared.generation;
}

static int64_t use_child(const atto_bytes_v1 *view) {
    uint64_t id = read_le64(view->data + 9);
    if (!id || id > INT64_MAX) return -1;
    size_t n = (size_t)view->length - 17;
    int ok = verify_row(prepared.stmt, (int64_t)id, view->data + 17, n);
    /* Reset releases the borrow on the SQLite blob even after a mismatch.
       Reset alone retains bindings, so clear explicitly on all paths. */
    int reset = sqlite3_reset(prepared.stmt);
    int clear = sqlite3_clear_bindings(prepared.stmt);
    if (clear != SQLITE_OK) (void)finalize_child();
    return ok && reset == SQLITE_OK && clear == SQLITE_OK ? (int64_t)n : -1;
}

/* Frame 5 prepares a verifier. Frame 6 carries LE generation, LE row ID,
   and expected bytes. Frame 7 closes that generation. No frame is retained. */
static int32_t session_blocking(const atto_bytes_v1 *view, int64_t *out) {
    if (!view || !view->length || !view->data || !out) return 1;
    uint8_t op = view->data[0];
    /* Non-mutating feature query. Bit 0 means statements (frames 5-7). */
    if (op == 8 && view->length == 1) {
        *out = 1;
        return 0;
    }
    if (op == 2 || op == 3) {
        atto_bytes_v1 body = {view->data + 1, view->length - 1};
        return run_bytes(op == 2, 1, &body, out);
    }
    if (op == 6) {
        if (view->length < 17 || view->length > MAX_LENGTH + 17) return 1;
    } else if (op == 7) {
        if (view->length != 9) return 1;
    } else if (view->length != 1 || (op != 1 && op != 4 && op != 5)) return 1;
    if (atomic_flag_test_and_set(&busy)) return 1;
    int64_t result = -1;
    sqlite3 *db = resolve(session_handle);
    if (op == 1 && !session_handle) {
        session_handle = acquire(1);
        if (session_handle) result = 1;
    } else if (op == 4 && !prepared.stmt && release(session_handle)) {
        session_handle = 0;
        result = 1;
    } else if (op == 5 && db && private_store(0) && sqlite3_get_autocommit(db)) {
        result = prepare_child(db);
    } else if ((op == 6 || op == 7) && db && prepared.stmt &&
               prepared.parent == session_handle &&
               read_le64(view->data + 1) == (uint64_t)prepared.generation) {
        if (op == 7) {
            if (finalize_child()) result = 1;
        } else if (private_store(0) && sqlite3_get_autocommit(db)) {
            result = use_child(view);
        }
    }
    atomic_flag_clear(&busy);
    if (result < 0) return 1;
    *out = result;
    return 0;
}

/* Fallback for worker EOF or a framing error before explicit close. */
#if defined(__linux__) && !defined(ATTO_STATIC_ONLY)
__attribute__((destructor))
#endif
static void close_session(void) {
    if (prepared.stmt) (void)finalize_child();
    if (session_handle && release(session_handle)) session_handle = 0;
}

static const atto_bytes_export_v1 byte_exports[] = {
    {"append_bytes_blocking", append_bytes_blocking},
    {"verify_bytes_blocking", verify_bytes_blocking},
    {"session_blocking", session_blocking}
};
static const atto_bytes_module_v1 descriptor = {
    {1,ATTO_DEP_BYTES_MINOR,sizeof descriptor,2,"archive_store",exports},
    3,byte_exports
};
const atto_module_v1 *atto_dep_query_v1(void) { return &descriptor.base; }
