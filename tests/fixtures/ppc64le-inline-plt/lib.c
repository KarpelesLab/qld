#include <stdio.h>

__thread int counter_qld = 40;

int bump_qld(int by) {
  counter_qld += by;
  return counter_qld;
}

void greet_qld(const char *name) { printf("hello, %s\n", name); }
