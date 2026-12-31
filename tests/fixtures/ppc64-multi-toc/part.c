/* Compiled three times, as PART 0 to 2. The asm fills most of the 64 KiB
 * one TOC pointer reaches, so no two parts share one. */
#include <stdio.h>

__asm__(".pushsection .toc,\"aw\",@progbits\n\t.skip 40000\n\t.popsection");

#define JOIN2(a, b) a##b
#define JOIN(a, b) JOIN2(a, b)

extern int part_1(int), part_2(int);
extern __thread int depth_qld;
extern int (*callback_qld)(int);

int JOIN(value_, PART) = 100 * (PART + 1);

int JOIN(part_, PART)(int x) {
  int result = x + JOIN(value_, PART);
  depth_qld++;
  printf("part %d: %d\n", PART, result);
#if PART == 0
  result += part_1(result);
#elif PART == 1
  result += part_2(result);
#endif
  /* r2 has to be right again here. */
  result += callback_qld(JOIN(value_, PART));
  return result + JOIN(value_, PART);
}
