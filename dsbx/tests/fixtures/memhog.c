// SPDX-License-Identifier: MIT

// memhog <mib> <seconds>: allocate and touch <mib> MiB, then sleep <seconds>.
// We write every page AND read it back into a checksum the program returns/prints,
// so the compiler can't dead-store-eliminate the writes (they become resident).
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    long mib = argc > 1 ? atol(argv[1]) : 64;
    int secs = argc > 2 ? atoi(argv[2]) : 5;
    size_t n = (size_t)mib * 1024 * 1024;
    volatile unsigned char *p = malloc(n);
    if (!p) { fprintf(stderr, "malloc failed\n"); return 2; }
    for (size_t i = 0; i < n; i += 4096) p[i] = (unsigned char)(i >> 12);
    unsigned long sum = 0;
    for (size_t i = 0; i < n; i += 4096) sum += p[i];
    printf("memhog: allocated %ld MiB (checksum %lu)\n", mib, sum);
    fflush(stdout);
    sleep(secs);
    return 0;
}
