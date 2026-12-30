#include <stdio.h>

extern int bump_qld(int by);
extern void greet_qld(const char *name);
extern int absent_qld(int) __attribute__((weak));

static int base = 1;

/* A function of the executable, called through the same sequence. */
int local_qld(int x) { return x + base; }

int main(void) {
  greet_qld("inline plt");
  int total = bump_qld(1) + bump_qld(1);
  if (absent_qld)
    total += absent_qld(1);
  printf("total=%d local=%d\n", total, local_qld(total));
  return 0;
}
