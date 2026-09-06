// SPDX-License-Identifier: MIT

// fdhog: open /dev/null until it fails; print how many succeeded. Used to verify
// RLIMIT_NOFILE — under a low max_open_files the count should be small.
#include <fcntl.h>
#include <stdio.h>
int main(void){
  int n = 0;
  while (open("/dev/null", O_RDONLY) >= 0) n++;
  printf("opened %d fds before failure\n", n);
  return 0;
}
