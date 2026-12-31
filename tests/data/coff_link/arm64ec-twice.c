/* The ARM64EC function both halves of the ARM64EC program call, compiled
   for arm64ec-w64-windows-gnu, and the entry point of a DLL with it. */
int ec_twice(int value) { return value * 2; }

int DllMainCRTStartup(void *instance, unsigned reason, void *reserved) {
  return 1;
}
