// Freestanding helpers for code that runs while the guest's libc owns the
// thread pointer (see rt.h): string/memory routines and syscall wrappers that
// go through the trusted stub. Return values follow the kernel: >= 0 on
// success, -errno on failure. Paths given to these are host paths: calls from
// the stub are not intercepted, so nothing is translated.
#pragma once
#include "rt.h"

#include <fcntl.h>
#include <sys/syscall.h>

#define RT_NOSSP __attribute__((no_stack_protector))
#define RT_INLINE static inline __attribute__((always_inline, no_stack_protector))

RT_INLINE size_t rt_strlen(const char *s) {
  size_t n = 0;
  while (s[n]) n++;
  return n;
}
RT_INLINE void rt_memcpy(void *d, const void *s, size_t n) {
  unsigned char *dd = d;
  const unsigned char *ss = s;
  while (n--) *dd++ = *ss++;
}
RT_INLINE void rt_memset(void *d, int c, size_t n) {
  unsigned char *dd = d;
  while (n--) *dd++ = (unsigned char)c;
}
RT_INLINE int rt_memeq(const void *a, const void *b, size_t n) {
  const unsigned char *x = a, *y = b;
  while (n--) if (*x++ != *y++) return 0;
  return 1;
}
// Append s to the NUL-terminated string in buf (capacity cap), truncating.
RT_INLINE void rt_strlcat(char *buf, const char *s, size_t cap) {
  size_t n = rt_strlen(buf);
  while (*s && n + 1 < cap) buf[n++] = *s++;
  if (cap) buf[n < cap ? n : cap - 1] = 0;
}

#define SYS(nr, a, b, c, d, e, f) rt_syscall(nr, (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), (long)(f))
RT_INLINE long rt_open(const char *p, int flags) { return SYS(__NR_openat, AT_FDCWD, p, flags | O_CLOEXEC, 0, 0, 0); }
RT_INLINE long rt_close(long fd) { return SYS(__NR_close, fd, 0, 0, 0, 0, 0); }
RT_INLINE long rt_read(long fd, void *b, size_t n) { return SYS(__NR_read, fd, b, n, 0, 0, 0); }
RT_INLINE long rt_write(long fd, const void *b, size_t n) { return SYS(__NR_write, fd, b, n, 0, 0, 0); }
RT_INLINE long rt_pread(long fd, void *b, size_t n, long off) { return SYS(__NR_pread64, fd, b, n, off, 0, 0); }
RT_INLINE long rt_mmap(void *a, size_t n, int prot, int flags, long fd, long off) {
  return SYS(__NR_mmap, a, n, prot, flags, fd, off);
}
RT_INLINE long rt_munmap(void *a, size_t n) { return SYS(__NR_munmap, a, n, 0, 0, 0, 0); }
RT_INLINE long rt_mprotect(void *a, size_t n, int prot) { return SYS(__NR_mprotect, a, n, prot, 0, 0, 0); }
RT_INLINE long rt_prctl(long op, long a, long b, long c, long d) { return SYS(__NR_prctl, op, a, b, c, d, 0); }
RT_INLINE int rt_is_err(long r) { return r < 0 && r > -4096; }
