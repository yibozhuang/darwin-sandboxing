// SPDX-License-Identifier: MIT

// forkspin <seconds>: parent forks one child; BOTH busy-loop for <seconds>.
// Two cores' worth of CPU — used to verify the exit summary reports tree-wide
// CPU (≈ 2*seconds), not just the leader's (≈ seconds).
#include <unistd.h>
#include <stdlib.h>
#include <time.h>

static void spin(double s) {
    struct timespec a;
    clock_gettime(CLOCK_MONOTONIC, &a);
    volatile unsigned long x = 0;
    for (;;) {
        for (int i = 0; i < 1000000; i++) x += i;
        struct timespec n;
        clock_gettime(CLOCK_MONOTONIC, &n);
        if ((n.tv_sec - a.tv_sec) + (n.tv_nsec - a.tv_nsec) / 1e9 >= s) break;
    }
}

int main(int argc, char **argv) {
    double s = argc > 1 ? atof(argv[1]) : 3.0;
    if (fork() == 0) { spin(s); return 0; }
    spin(s);
    return 0;
}
