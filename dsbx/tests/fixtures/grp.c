// SPDX-License-Identifier: MIT

// grp: print the process's real kernel credential — euid/egid and the
// supplementary group list (getgroups, not directory lookup). Used to verify
// privilege drop, including that root's supplementary groups don't leak.
#include <unistd.h>
#include <stdio.h>

int main(void) {
    gid_t g[128];
    int n = getgroups(128, g);
    printf("getgroups(%d):", n);
    for (int i = 0; i < n; i++) printf(" %u", g[i]);
    printf("\n  euid=%u egid=%u\n", geteuid(), getegid());
    return 0;
}
