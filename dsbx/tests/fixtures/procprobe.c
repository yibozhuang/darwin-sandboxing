// SPDX-License-Identifier: MIT

// procprobe: print whether this process can inspect/enumerate OTHER processes.
// Used to verify hide_processes (process-visibility isolation).
#include <libproc.h>
#include <stdio.h>
int main(void){
  char p[4096] = {0};
  int can_inspect = proc_pidpath(1, p, sizeof(p)) > 0;   // pid 1 = launchd
  int n = proc_listpids(1 /*PROC_ALL_PIDS*/, 0, NULL, 0) / 4;
  printf("inspect=%d enumerate=%d\n", can_inspect, n);
  return 0;
}
