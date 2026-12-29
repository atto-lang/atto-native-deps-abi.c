#include "atto/native/abi.h"
#include <sqlite3.h>
#include <zstd.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* A separate in-memory connection belongs to each invocation. SQLite
   borrows the compressed buffer until the INSERT statement is finalized. */
static int32_t roundtrip(int64_t length, int64_t level, int64_t *out) {
    if (!out || length < 1 || length > 1048576 || level < 1 || level > 9)
        return 1;
    size_t n = (size_t)length, capacity = ZSTD_compressBound(n);
    if (ZSTD_isError(capacity) || capacity > INT_MAX) return 1;
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    unsigned char *plain = NULL, *packed = NULL, *restored = NULL;
    int ok = 0;
    int transaction_started = 0;
    plain = malloc(n);
    if (!plain) goto cleanup;
    packed = malloc(capacity);
    if (!packed) goto cleanup;
    restored = malloc(n);
    if (!restored) goto cleanup;
    for (size_t i = 0; i < n; ++i) plain[i] = (unsigned char)(i ^ (i >> 8));
    size_t size = ZSTD_compress(packed, capacity, plain, n, (int)level);
    if (ZSTD_isError(size) || size > capacity) goto cleanup;
    if (sqlite3_open(":memory:", &db) != SQLITE_OK) goto cleanup;
    if (sqlite3_exec(db, "CREATE TABLE payload(data BLOB NOT NULL); BEGIN", NULL, NULL, NULL)
        != SQLITE_OK) goto cleanup;
    transaction_started = 1;
    if (sqlite3_prepare_v2(db, "INSERT INTO payload VALUES(?)", -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_bind_blob(stmt, 1, packed, (int)size, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_DONE) goto cleanup;
    int status = sqlite3_finalize(stmt);
    stmt = NULL;
    if (status != SQLITE_OK) goto cleanup;
    if (sqlite3_prepare_v2(db, "SELECT data FROM payload", -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_ROW) goto cleanup;
    const void *blob = sqlite3_column_blob(stmt, 0);
    if (!blob || sqlite3_column_bytes(stmt, 0) != (int)size) goto cleanup;
    /* SQLite owns blob until the next step or finalize. */
    size_t decoded = ZSTD_decompress(restored, n, blob, size);
    if (ZSTD_isError(decoded) || decoded != n || memcmp(plain, restored, n) ||
        sqlite3_step(stmt) != SQLITE_DONE) goto cleanup;
    status = sqlite3_finalize(stmt);
    stmt = NULL;
    if (status != SQLITE_OK || sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
        goto cleanup;
    ok = 1;
cleanup:
    if (stmt && sqlite3_finalize(stmt) != SQLITE_OK) ok = 0;
    if (db) {
        /* A failed open may still supply a handle. Only close it. */
        if (transaction_started && !sqlite3_get_autocommit(db)) {
            ok = 0;
            (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        }
        if (sqlite3_close(db) != SQLITE_OK) ok = 0;
    }
    free(restored);
    free(packed);
    free(plain);
    if (!ok) return 1;
    *out = length;
    return 0;
}

static const atto_export_v1 exports[] = {
    {"roundtrip_blocking", ATTO_DEP_I64_I64_TO_I64, 0, roundtrip}
};
static const atto_module_v1 descriptor = {1, 0, sizeof descriptor, 1, "archive", exports};
const atto_module_v1 *atto_dep_query_v1(void) { return &descriptor; }
