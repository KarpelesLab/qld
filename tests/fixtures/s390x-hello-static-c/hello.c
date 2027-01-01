#include <stdio.h>

/* Some s390x static C libraries provide no IFUNCs. Supply one here so the
   executable always exercises the startup relocation checked by readelf. */
static const char *greeting(void) {
    return "hello, world";
}

static __typeof__(greeting) *resolve_message(void) {
    return greeting;
}

const char *message(void) __attribute__((ifunc("resolve_message")));

int main(void) {
    puts(message());
    return 0;
}
