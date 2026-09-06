// SPDX-License-Identifier: MIT

// spin <seconds>: busy-loop burning CPU for <seconds> of wall time.
// Used to verify the cpu_percent throttle: unthrottled it pegs ~100% of a core.
#include <stdlib.h>
#include <stdio.h>
#include <time.h>

int main(int argc, char **argv) {
    double secs = argc > 1 ? atof(argv[1]) : 3.0;
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    volatile unsigned long x = 0;
    for (;;) {
        for (int i = 0; i < 1000000; i++) x += i;
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        double el = (now.tv_sec - start.tv_sec) + (now.tv_nsec - start.tv_nsec) / 1e9;
        if (el >= secs) break;
    }
    printf("spin: done after %.1fs wall\n", secs);
    return 0;
}
