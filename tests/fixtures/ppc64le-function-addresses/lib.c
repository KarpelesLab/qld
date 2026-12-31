#include <stdio.h>

/* Enough of the library's own data for its TOC pointer to matter: calling
   through a pointer must not depend on the executable's. */
static int calls_qld;

int twice_qld(int value) {
    calls_qld++;
    return value * 2;
}

int (*library_twice_qld(void))(int) {
    return twice_qld;
}

int apply_qld(int (*function)(int), int value) {
    int result = function(value);
    printf("library: %d\n", result);
    return result;
}

int calls_so_far_qld(void) {
    return calls_qld;
}
