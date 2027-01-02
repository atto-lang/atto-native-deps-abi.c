#define _GNU_SOURCE
#include "../src/loader.h"
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_IMAGE_BYTES (256u * 1024u * 1024u)

// Invoke only from a trusted host after graph admission. Store must be private.
static void fail(const char *message) {
    fprintf(stderr, "%s\n", message);
    exit(64);
}

static int64_t number(const char *s) {
    char *end;
    errno = 0;
    intmax_t n = strtoimax(s, &end, 10);
    if (errno || end == s || *end || n < INT64_MIN || n > INT64_MAX)
        fail("invalid integer");
    return (int64_t)n;
}

static void copy_file(int from, int to) {
    unsigned char buf[65536];
    ssize_t n;
    size_t remaining = MAX_IMAGE_BYTES;
    while ((n = read(from, buf, sizeof buf)) > 0) {
        if ((size_t)n > remaining) fail("image too large");
        remaining -= (size_t)n;
        for (ssize_t i = 0; i < n;) {
            ssize_t written = write(to, buf + i, (size_t)(n - i));
            if (written <= 0) fail("write failed");
            i += written;
        }
    }
    if (n < 0) fail("read failed");
}

static int verified(int input, const char *digest) {
    struct stat st;
    if (input < 0 || fstat(input, &st) || !S_ISREG(st.st_mode))
        fail("expected regular file");
    if (st.st_size <= 0 || st.st_size > MAX_IMAGE_BYTES) fail("invalid image size");
    int fd = memfd_create("atto-dep", MFD_ALLOW_SEALING | MFD_CLOEXEC);
    if (fd < 0) fail("memfd unavailable");
    copy_file(input, fd);
    close(input);
    if (fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL)
        || lseek(fd, 0, SEEK_SET)) fail("could not seal");
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1) fail("digest init");
    unsigned char buf[65536], hash[32];
    ssize_t n;
    while ((n = read(fd, buf, sizeof buf)) > 0)
        if (EVP_DigestUpdate(ctx, buf, (size_t)n) != 1) fail("digest update");
    unsigned int len;
    if (n < 0 || EVP_DigestFinal_ex(ctx, hash, &len) != 1 || len != 32)
        fail("digest failed");
    EVP_MD_CTX_free(ctx);
    char hex[65];
    for (size_t i = 0; i < 32; i++) snprintf(hex + i * 2, 3, "%02x", (unsigned)hash[i]);
    if (strcmp(hex, digest) || lseek(fd, 0, SEEK_SET)) fail("digest mismatch");
    return fd;
}

// EOF is legal only between requests. Validate the first frame before
// loading the image, including before any dependency constructor runs.
struct frame { uint8_t *data; uint32_t length; };

static int next_frame(struct frame *frame) {
    uint8_t h[4];
    size_t n = fread(h, 1, sizeof h, stdin);
    if (!n && feof(stdin) && !ferror(stdin)) return 0;
    if (n != sizeof h) return -1;
    uint32_t len = h[0] | (uint32_t)h[1] << 8 | (uint32_t)h[2] << 16 | (uint32_t)h[3] << 24;
    if (len > ATTO_DEP_BYTES_LIMIT) return -1;
    frame->data = malloc(len ? len : 1);
    if (!frame->data || fread(frame->data, 1, len, stdin) != len) return -1;
    frame->length = len;
    return 1;
}

static int32_t serve(const atto_grant_v1 *bound, const char *key, void *ctx) {
    struct frame *frame = ctx;
    for (;;) {
        atto_bytes_v1 view = {frame->data, frame->length};
        int64_t result = 0;
        int rc = atto_call_bytes(bound, key, &view, &result);
        free(frame->data);
        frame->data = NULL;
        if (rc && rc != ATTO_CALL_ERROR) return rc;
        if (printf("%d %" PRId64 "\n", rc, result) < 0 || fflush(stdout)) return 64;
        int next = next_frame(frame);
        if (next <= 0) return next ? 64 : ATTO_OK;
    }
}

int main(int argc, char **argv) {
    if ((argc != 8 && argc != 9 && argc != 10) || strcmp(argv[1], "regular") ||
        strcmp(argv[2], argv[3])) return ATTO_DENIED;
    const char *name = argv[3], *hash = argv[4];
    if (!*name || strlen(name) > 63 || (*name >= '0' && *name <= '9') ||
        name[strspn(name, "abcdefghijklmnopqrstuvwxyz_0123456789")] ||
        strlen(hash) != 64 || strspn(hash, "0123456789abcdef") != 64)
        fail("invalid grant");
    int worker = argc == 8 && !strcmp(argv[6], "serve-bytes");
    if (worker && (fcntl(STDIN_FILENO, F_GETFD) < 0 || fcntl(STDOUT_FILENO, F_GETFD) < 0))
        fail("missing worker stream");
    int bytes = argc == 9 && !strcmp(argv[6], "call-bytes");
    int buffer = argc == 9 && !strcmp(argv[6], "call-buffer");
    if (buffer && fcntl(STDOUT_FILENO, F_GETFD) < 0) fail("missing output stream");
    size_t length = 0;
    if (bytes || buffer) {
        const char *n = argv[8];
        if (!*n || (*n == '0' && n[1]) || n[strspn(n, "0123456789")] ||
            number(n) > ATTO_DEP_BYTES_LIMIT || fcntl(STDIN_FILENO, F_GETFD) < 0)
            fail("invalid byte input");
        length = (size_t)number(n);
    }
    int dir = open(argv[5], O_DIRECTORY | O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat st;
    if (dir < 0 || fstat(dir, &st) || st.st_uid != geteuid() || (st.st_mode & 077))
        fail("private store required");
    int flags = O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC;
    if (argc == 8 && !strcmp(argv[6], "install")) {
        int fd = verified(open(argv[7], flags), hash);
        int temp = openat(dir, ".", O_TMPFILE | O_WRONLY | O_CLOEXEC, 0600);
        if (temp < 0) fail("store requires O_TMPFILE");
        copy_file(fd, temp);
        char path[64];
        snprintf(path, sizeof path, "/proc/self/fd/%d", temp);
        if (fsync(temp)) fail("sync failed");
        if (linkat(AT_FDCWD, path, dir, hash, AT_SYMLINK_FOLLOW)) {
            if (errno != EEXIST) fail("publish failed");
            close(verified(openat(dir, hash, flags), hash));
        }
        if (fsync(dir)) fail("directory sync failed");
        close(temp);
        close(fd);
        close(dir);
        return 0;
    }
    if (!worker && !bytes && !buffer && (argc != 10 || strcmp(argv[6], "call"))) fail("invalid command");
    int64_t result;
    int fd = verified(openat(dir, hash, flags), hash);
    close(dir);
    atto_grant_v1 grant = {ATTO_REGULAR, 1, name, fd, NULL};
    int rc;
    if (worker) {
        struct frame frame = {0};
        int first = next_frame(&frame);
        rc = first == 1 ? atto_with_module(&grant, argv[7], serve, &frame)
                        : (first ? 64 : ATTO_OK);
        free(frame.data);
        close(fd);
        return rc;
    }
    if (bytes || buffer) {
        // Finish framing before dlopen can execute any module constructor.
        uint8_t *data = malloc(length ? length : 1);
        if (!data) fail("byte allocation failed");
        if (fread(data, 1, length, stdin) != length || fgetc(stdin) != EOF || ferror(stdin)) {
            free(data);
            fail("byte length mismatch");
        }
        atto_bytes_v1 view = {data, length};
        if (buffer) {
            uint8_t *out = malloc(ATTO_DEP_BUFFER_LIMIT);
            if (!out) fail("output allocation failed");
            uint64_t n;
            rc = atto_call_buffer(&grant, argv[7], &view, out, ATTO_DEP_BUFFER_LIMIT, &n);
            if (!rc) {
                uint8_t header[4] = {n, n >> 8, n >> 16, n >> 24};
                if (fwrite(header, 1, 4, stdout) != 4 || fwrite(out, 1, n, stdout) != n ||
                    fflush(stdout)) rc = ATTO_CALL_ERROR;
            }
            free(out);
            free(data);
            close(fd);
            return rc;
        }
        rc = atto_call_bytes(&grant, argv[7], &view, &result);
        free(data);
    } else {
        rc = atto_call_dynamic(&grant, argv[7], number(argv[8]), number(argv[9]), &result);
    }
    close(fd);
    if (rc) fprintf(stderr, "native status %d\n", rc);
    else printf("%" PRId64 "\n", result);
    return rc;
}
