/* The x86-64 half of the ARM64EC program, compiled for
   x86_64-w64-windows-gnu. */

int ec_twice(int value);

int x64_add(int a, int b) { return a + b; }

int (*x64_pointer(void))(int, int) { return x64_add; }

/* Calls through a pointer to ARM64EC code. */
int x64_apply(int (*function)(int), int value) { return function(value); }

/* Calls ARM64EC code by name. */
int x64_calls_ec(int value) { return ec_twice(value) + 1; }
