// SPDX-License-Identifier: MIT

// forkhog <mib> <seconds>: parent forks one child; the CHILD allocates+touches
// <mib> MiB while the parent just waits. Used to prove resource accounting must
// sum the whole process tree, not just the leader (whose own footprint is tiny).
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>

static unsigned long eat(long mib) {
    size_t n = (size_t)mib * 1024 * 1024;
    volatile unsigned char *p = malloc(n);
    if (!p) { fprintf(stderr, "malloc failed\n"); _exit(2); }
    for (size_t i = 0; i < n; i += 4096) p[i] = (unsigned char)(i >> 12);
    unsigned long sum = 0;
    for (size_t i = 0; i < n; i += 4096) sum += p[i];
    return sum;
}

int main(int argc, char **argv) {
    long mib = argc > 1 ? atol(argv[1]) : 200;
    int secs = argc > 2 ? atoi(argv[2]) : 4;
    pid_t c = fork();
    if (c == 0) {
        unsigned long s = eat(mib);
        printf("child %d ate %ld MiB (checksum %lu)\n", getpid(), mib, s);
        fflush(stdout);
        sleep(secs);
        return 0;
    }
    printf("parent %d waiting on child %d\n", getpid(), c);
    fflush(stdout);
    sleep(secs);
    int st;
    waitpid(c, &st, 0);
    return 0;
}
