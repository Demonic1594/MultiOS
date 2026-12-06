// mos32: can this device run 32-bit programs? Built as a static 32-bit
// executable (armv7 for arm64 devices, i686 for x86_64 ones) and run by the
// test app and the Termux kit. If the CPU or the kernel has no 32-bit mode,
// exec fails ("Exec format error") and this never runs; a guest with 32-bit
// apps would then need a translator.
#include <stdio.h>
#include <sys/utsname.h>

int main(void) {
  struct utsname u;
  if (uname(&u)) return 1;
  printf("32-bit programs run: %zu-bit process, kernel reports %s\n", sizeof(void *) * 8, u.machine);
  return sizeof(void *) == 4 ? 0 : 1;
}
