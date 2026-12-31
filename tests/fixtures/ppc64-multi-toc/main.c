#include <stdio.h>

extern int part_0(int);

__thread int depth_qld;

static int twice(int x) { return 2 * x; }
int (*callback_qld)(int) = twice;

int main(void) {
  int result = part_0(1);
  printf("result %d, depth %d\n", result, depth_qld);
  return 0;
}
