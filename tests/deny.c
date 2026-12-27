#define _GNU_SOURCE
#include "atto/native/abi.h"
#include <assert.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)argv;
    int fd = memfd_create("probe", MFD_ALLOW_SEALING);
    int input = open("build/probe.so", O_RDONLY);
    assert(input >= 0 && fd >= 0);
    char buf[4096];
    ssize_t n;
    while ((n = read(input, buf, sizeof buf)) > 0) assert(write(fd, buf, n) == n);
    assert(n == 0);
    close(input);
    atto_grant_v1 g = {ATTO_REGULAR, 1, "probe", fd, 0};
    int64_t out = 0;
#define RUN() atto_call_dynamic(&g, "f", 1, 2, &out)
    assert(RUN() == ATTO_DENIED);
    assert(!fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK));
    g.profile = ATTO_TENANT;
    assert(RUN() == ATTO_DENIED);
    g.profile = ATTO_REGULAR;
    g.allow_native = 0;
    assert(RUN() == ATTO_DENIED);
    g.allow_native = 1;
    if (argc == 1) return 0;
    RUN(); /* Positive control: constructor must terminate with 99. */
    return 1;
}
