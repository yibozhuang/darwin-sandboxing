// SPDX-License-Identifier: MIT

// bgstate: print this process's Darwin background-QoS state. dsbx's `background`
// flag calls setpriority(PRIO_DARWIN_PROCESS, .., PRIO_DARWIN_BG); a process in
// that tier reports getpriority(PRIO_DARWIN_PROCESS)==1 (else 0). This is the
// observable that actually reflects the tier (getiopolicy_np does not).
#include <sys/resource.h>
#include <stdio.h>
int main(void){
  printf("darwin_bg=%d\n", getpriority(PRIO_DARWIN_PROCESS, 0));
  return 0;
}
