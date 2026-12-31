#include <stdio.h>

extern int twice_qld(int value);
extern int apply_qld(int (*function)(int), int value);
extern int (*library_twice_qld(void))(int);
extern int calls_so_far_qld(void);

static int offset_qld = 100;

static int shifted_qld(int value) {
    return value + offset_qld;
}

static int unshifted_qld(int value) {
    return value;
}

/* Volatile, or a compiler may see through the resolver. */
static volatile int no_shift_qld;

static int (*resolve_shift_qld(void))(int) {
    return no_shift_qld ? unshifted_qld : shifted_qld;
}

int shift_qld(int value) __attribute__((ifunc("resolve_shift_qld")));

/* Not position-independent, and read-only (compilers would use
   .data.rel.ro): both are addresses of stubs in the executable, which the
   library calls with its own TOC pointer. The index is volatile so that the
   compiler reads the table. */
static int (*const functions_qld[])(int)
    __attribute__((section(".rodata.functions_qld"))) = {twice_qld, shift_qld};
static volatile int first_qld;

int main(void) {
    apply_qld(functions_qld[first_qld], 21);
    apply_qld(functions_qld[first_qld + 1], 1);
    printf("direct: %d %d\n", twice_qld(4), shift_qld(5));
    printf("same address: %d\n", library_twice_qld() == twice_qld);
    printf("calls: %d\n", calls_so_far_qld());
    return 0;
}
