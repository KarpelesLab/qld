/* A freestanding ARM64EC program that calls x86-64 code (arm64ec-x64.c)
   and is called back by it, compiled for arm64ec-w64-windows-gnu. */

typedef void *HANDLE;
__declspec(dllimport) HANDLE GetStdHandle(unsigned long id);
__declspec(dllimport) int WriteFile(HANDLE file, const void *data,
                                    unsigned long size, unsigned long *written,
                                    void *overlapped);
/* Without dllimport: the call goes through the import thunk. */
__attribute__((noreturn)) void ExitProcess(unsigned int code);

int x64_add(int a, int b);
int x64_apply(int (*function)(int), int value);
int x64_calls_ec(int value);
int (*x64_pointer(void))(int, int);
int ec_twice(int value); /* arm64ec-twice.c */

static int minus_one(int value) { return value - 1; }

static void print(const char *text, unsigned long size) {
  unsigned long written;
  WriteFile(GetStdHandle((unsigned long)-11), text, size, &written, 0);
}

static char *number(char *out, unsigned int value) {
  char digits[10];
  int count = 0;
  do {
    digits[count++] = (char)('0' + value % 10);
    value /= 10;
  } while (value);
  while (count)
    *out++ = digits[--count];
  *out++ = ' ';
  return out;
}

void mainCRTStartup(void) {
  static const char hello[] = "hello from qld arm64ec\n";
  char line[64];
  char *out = line;
  print(hello, sizeof(hello) - 1);
  out = number(out, (unsigned int)x64_add(40, 2));
  out = number(out, (unsigned int)x64_apply(minus_one, 8));
  out = number(out, (unsigned int)x64_calls_ec(2));
  out = number(out, (unsigned int)x64_pointer()(4, 5));
  out = number(out, (unsigned int)ec_twice(21));
  out[-1] = '\n';
  print(line, (unsigned long)(out - line));
  ExitProcess(0);
}
