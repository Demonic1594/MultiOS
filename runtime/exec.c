// In-process execve for the guest.
//
// The kernel's execve would load the program with the host's view of "/" and
// drop our SIGSYS handler (while our seccomp filter stays, so the first trapped
// call would kill the process). So when the guest calls execve/execveat, the
// SIGSYS handler does what the kernel does, in userspace:
//
//   1. checks that the file exists, is a regular executable file and is an ELF
//      for this CPU or a #! script (errors return to the caller, as execve's);
//   2. copies path, argv and envp out of the guest's memory;
//   3. switches to a stack of our own, unmaps every mapping that isn't the
//      runtime's (a snapshot taken before the guest started), closes
//      O_CLOEXEC descriptors and resets caught signals to SIG_DFL;
//   4. loads the new program and its interpreter, builds a new initial stack
//      and jumps to it.
//
// Not emulated (yet): killing the caller's other threads (exec from a
// multithreaded process), and set-id bits / capabilities (never apply in an
// app sandbox anyway).
//
// Freestanding: runs inside the SIGSYS handler (see rt.h).
#define _GNU_SOURCE
#include "rtlib.h"

#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <ucontext.h>
#include <unistd.h>

#define EXEC_STACK_SIZE (256UL << 10)
#define MAX_KEEP 512
#define ARGS_LIMIT (2UL << 20)  // like the kernel's default ARG_MAX
#define SIGSYS_BIT (1ULL << (SIGSYS - 1))

struct range { uintptr_t lo, hi; };
static struct range keep[MAX_KEEP];
static int nkeep;
static char *exec_stack_top;
static char maps_buf[64 << 10];

// ---- /proc/self/maps ----------------------------------------------------------
RT_NOSSP static int hexval(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

RT_NOSSP static int parse_range(const char *s, const char *end, struct range *r) {
  uintptr_t v[2] = {0, 0};
  for (int k = 0; k < 2; k++) {
    int d, n = 0;
    while (s < end && (d = hexval(*s)) >= 0) v[k] = v[k] * 16 + (uintptr_t)d, s++, n++;
    if (!n) return -1;
    if (k == 0) {
      if (s >= end || *s != '-') return -1;
      s++;
    }
  }
  r->lo = v[0];
  r->hi = v[1];
  return 0;
}

// Call fn on every mapping, streaming /proc/self/maps. The kernel resumes each
// read from the address it reached, so fn may unmap ranges as it goes.
RT_NOSSP static long for_each_mapping(void (*fn)(struct range, void *), void *ctx) {
  long fd = rt_open("/proc/self/maps", O_RDONLY);
  if (fd < 0) return fd;
  size_t carry = 0;
  for (;;) {
    long n = rt_read(fd, maps_buf + carry, sizeof maps_buf - carry);
    if (n <= 0) break;
    size_t len = carry + (size_t)n, start = 0;
    for (size_t i = 0; i < len; i++) {
      if (maps_buf[i] != '\n') continue;
      struct range r;
      if (!parse_range(maps_buf + start, maps_buf + i, &r)) fn(r, ctx);
      start = i + 1;
    }
    carry = len - start;
    for (size_t i = 0; i < carry; i++) maps_buf[i] = maps_buf[start + i];
    if (carry == sizeof maps_buf) carry = 0;  // absurdly long line: drop it
  }
  rt_close(fd);
  return 0;
}

RT_NOSSP static void add_keep(struct range r, void *ctx) {
  (void)ctx;
  if (nkeep < MAX_KEEP) keep[nkeep++] = r;
  else nkeep = -1;
}

int rt_exec_init(void) {
  long s = rt_mmap(NULL, EXEC_STACK_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (rt_is_err(s)) return (int)s;
  rt_prctl(PR_SET_VMA, 0 /* PR_SET_VMA_ANON_NAME */, s, EXEC_STACK_SIZE, (long)"multios:exec-stack");
  exec_stack_top = (char *)s + EXEC_STACK_SIZE;
  nkeep = 0;
  long r = for_each_mapping(add_keep, 0);
  if (r) return (int)r;
  return nkeep < 0 ? -ENOMEM : 0;
}

// Unmap the parts of r that are not the runtime's, nor the extra range.
RT_NOSSP static void unmap_guest_part(struct range r, void *ctx) {
  const struct range *extra = ctx;
  uintptr_t cur = r.lo;
  while (cur < r.hi) {
    uintptr_t skip_to = 0, next = r.hi;
    for (int i = 0; i <= nkeep; i++) {
      const struct range *k = i < nkeep ? &keep[i] : extra;
      if (k->lo <= cur && cur < k->hi) skip_to = k->hi < r.hi ? k->hi : r.hi;
      else if (k->lo > cur && k->lo < next) next = k->lo;
    }
    if (skip_to) {
      cur = skip_to;
      continue;
    }
    rt_munmap((void *)cur, next - cur);
    cur = next;
  }
}

// ---- exec ---------------------------------------------------------------------
struct exec_req {
  size_t size;  // of this whole region
  unsigned long long mask;
  char exe_host[RT_PATH_MAX], exe_guest[RT_PATH_MAX], execfn[RT_PATH_MAX];
  char comm[16];
  char **argv, **envp;
  char data[];
};

RT_NOSSP static void fd_path(char *buf, long fd) {  // "/proc/self/fd/<fd>"
  rt_memcpy(buf, "/proc/self/fd/", 15);
  char tmp[24];
  int n = 0;
  do tmp[n++] = (char)('0' + fd % 10), fd /= 10;
  while (fd);
  char *p = buf + 14;
  while (n) *p++ = tmp[--n];
  *p = 0;
}

// Open the file to execute and check what the kernel would. On success
// returns the fd and fills host/guest with its resolved paths.
RT_NOSSP static long open_exec(long dirfd, const char *path, long flags, char *host, char *guest) {
  long fd;
  char fp[40];
  if ((flags & AT_EMPTY_PATH) && path[0] == 0) {
    fd = SYS(__NR_fcntl, dirfd, F_DUPFD_CLOEXEC, 0, 0, 0, 0);
  } else {
    char buf[RT_ROOT_MAX + RT_PATH_MAX];
    const char *m = rt_map_path(path, buf, sizeof buf);
    if (!m) return -ENAMETOOLONG;
    fd = SYS(__NR_openat, dirfd, m, O_RDONLY | O_CLOEXEC | (flags & AT_SYMLINK_NOFOLLOW ? O_NOFOLLOW : 0), 0, 0, 0);
  }
  if (fd < 0) return fd;
  struct stat st;
  long r = SYS(__NR_fstat, fd, &st, 0, 0, 0, 0);
  if (!r && !S_ISREG(st.st_mode)) r = -EACCES;
  fd_path(fp, fd);
  if (!r) r = SYS(__NR_faccessat, AT_FDCWD, fp, X_OK, 0, 0, 0);
  if (!r) {
    r = SYS(__NR_readlinkat, AT_FDCWD, fp, host, RT_PATH_MAX - 1, 0, 0);
    if (r >= 0) {
      host[r] = 0;
      rt_memcpy(guest, host, (size_t)r + 1);
      guest[rt_unmap_path(guest, r)] = 0;
      r = 0;
    }
  }
  if (r) {
    rt_close(fd);
    return r;
  }
  return fd;
}

// Is fd an ELF executable for this CPU whose interpreter (if any) exists?
RT_NOSSP static long check_elf(long fd) {
  Elf64_Ehdr eh;
  if (rt_pread(fd, &eh, sizeof eh, 0) != (long)sizeof eh || !rt_memeq(eh.e_ident, ELFMAG, SELFMAG) ||
      eh.e_ident[EI_CLASS] != ELFCLASS64 || (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) ||
      eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 64)
    return -ENOEXEC;
#if defined(__aarch64__)
  if (eh.e_machine != EM_AARCH64) return -ENOEXEC;
#else
  if (eh.e_machine != EM_X86_64) return -ENOEXEC;
#endif
  Elf64_Phdr ph[64];
  long n = (long)(eh.e_phnum * sizeof(Elf64_Phdr));
  if (rt_pread(fd, ph, (size_t)n, (long)eh.e_phoff) != n) return -ENOEXEC;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type != PT_INTERP) continue;
    char interp[RT_PATH_MAX], buf[RT_ROOT_MAX + RT_PATH_MAX];
    if (!ph[i].p_filesz || ph[i].p_filesz >= sizeof interp ||
        rt_pread(fd, interp, ph[i].p_filesz, (long)ph[i].p_offset) != (long)ph[i].p_filesz)
      return -ENOEXEC;
    interp[ph[i].p_filesz] = 0;
    const char *m = rt_map_path(interp, buf, sizeof buf);
    if (!m) return -ENAMETOOLONG;
    long r = SYS(__NR_faccessat, AT_FDCWD, m, X_OK, 0, 0, 0);
    if (r) return r == -EACCES ? -EACCES : -ENOENT;
  }
  return 0;
}

RT_NOSSP static int is_space(char c) { return c == ' ' || c == '\t'; }

RT_NOSSP static long count_strings(char *const *v, size_t *count, size_t *bytes) {
  *count = 0;
  for (; v && v[*count]; (*count)++) {
    *bytes += rt_strlen(v[*count]) + 1 + sizeof(char *);
    if (*bytes > ARGS_LIMIT) return -E2BIG;
  }
  return 0;
}

RT_NOSSP static char *put(char **dst, const char *s) {
  size_t n = rt_strlen(s) + 1;
  rt_memcpy(*dst, s, n);
  char *r = *dst;
  *dst += n;
  return r;
}

__attribute__((noreturn)) RT_NOSSP static void die(const char *what, const char *why) {
  const char *pre = "mos-run: exec: ";
  rt_write(2, pre, rt_strlen(pre));
  rt_write(2, what, rt_strlen(what));
  rt_write(2, ": ", 2);
  rt_write(2, why, rt_strlen(why));
  rt_write(2, "\n", 1);
  SYS(__NR_exit_group, 127, 0, 0, 0, 0, 0);
  __builtin_unreachable();
}

// Point of no return: we are on the exec stack and own the process.
__attribute__((noreturn)) RT_NOSSP static void exec_commit(void *arg) {
  struct exec_req *q = arg;
  struct range self = {(uintptr_t)q, (uintptr_t)q + q->size};
  for_each_mapping(unmap_guest_part, &self);

  // Close O_CLOEXEC descriptors. procfs walks the fd table by number, so
  // closing while reading is fine.
  long dfd = rt_open("/proc/self/fd", O_RDONLY | O_DIRECTORY);
  if (dfd >= 0) {
    char d[4096];
    long n;
    while ((n = SYS(__NR_getdents64, dfd, d, sizeof d, 0, 0, 0)) > 0) {
      for (long off = 0; off < n;) {
        unsigned short reclen;
        rt_memcpy(&reclen, d + off + 16, 2);
        const char *name = d + off + 19;
        long fd = 0;
        int ok = *name != 0;
        for (const char *c = name; *c; c++) {
          if (*c < '0' || *c > '9') ok = 0;
          fd = fd * 10 + (*c - '0');
        }
        if (ok && fd != dfd) {
          long fl = SYS(__NR_fcntl, fd, F_GETFD, 0, 0, 0, 0);
          if (fl > 0 && (fl & FD_CLOEXEC)) rt_close(fd);
        }
        off += reclen;
      }
    }
    rt_close(dfd);
  }

  // Caught signals go back to SIG_DFL (ignored ones stay ignored); the
  // alternate signal stack is gone; the mask is kept.
  for (int sig = 1; sig <= 64; sig++) {
    if (sig == SIGKILL || sig == SIGSTOP || sig == SIGSYS) continue;
    unsigned char old[32];
    void *h;
    if (SYS(__NR_rt_sigaction, sig, 0, old, 8, 0, 0)) continue;
    rt_memcpy(&h, old, sizeof h);
    if (h != (void *)SIG_DFL && h != (void *)SIG_IGN) {
      unsigned char dfl[32];
      rt_memset(dfl, 0, sizeof dfl);
      SYS(__NR_rt_sigaction, sig, dfl, 0, 8, 0, 0);
    }
  }
  rt_reset_guest_sigsys();
  rt_binder_reset();  // its fds are close-on-exec, its mappings are gone
  rt_cred_exec();     // capabilities across exec (before the aux vector is built)
  stack_t ss;
  rt_memset(&ss, 0, sizeof ss);
  ss.ss_flags = SS_DISABLE;
  SYS(__NR_sigaltstack, &ss, 0, 0, 0, 0, 0);
  SYS(__NR_rt_sigprocmask, SIG_SETMASK, &q->mask, 0, 8, 0, 0);
  rt_prctl(PR_SET_NAME, (long)q->comm, 0, 0, 0);

  static char err[512];
  static struct rt_image image, interp;
  if (rt_load_elf(q->exe_host, &image, err, sizeof err)) die(q->exe_guest, err);
  int dynamic = image.interp[0] != 0;
  if (dynamic) {
    char buf[RT_ROOT_MAX + RT_PATH_MAX];
    const char *m = rt_map_path(image.interp, buf, sizeof buf);
    if (!m || rt_load_elf(m, &interp, err, sizeof err)) die(image.interp, m ? err : "path too long");
  }
  rt_set_exe(q->exe_guest, q->exe_host);
  void *sp = rt_build_stack(&image, dynamic ? &interp : 0, q->argv, q->envp, q->execfn, err, sizeof err);
  if (!sp) die(q->exe_guest, err);
  rt_munmap(q, q->size);
  rt_enter(sp, dynamic ? interp.entry : image.entry);
}

RT_NOSSP long rt_exec(long dirfd, const char *path, char *const argv[], char *const envp[], long flags, void *ucv) {
  if (!path) return -EFAULT;
  if (!exec_stack_top || nkeep <= 0) return -ENOSYS;
  if (rt_strlen(path) >= RT_PATH_MAX) return -ENAMETOOLONG;

  // Small things first, on this (guest) stack; the request region later.
  static char host[RT_PATH_MAX], guest[RT_PATH_MAX];  // only used before commit
  long fd = open_exec(dirfd, path, flags, host, guest);
  if (fd < 0) return fd;

  char head[256];
  long n = rt_pread(fd, head, sizeof head - 1, 0);
  head[n > 0 ? n : 0] = 0;
  char sh_interp[RT_PATH_MAX], sh_arg[256];
  int script = n > 2 && head[0] == '#' && head[1] == '!';
  sh_arg[0] = 0;
  if (script) {
    // "#!interp [one argument]", as the kernel parses it.
    char *p = head + 2, *e;
    for (e = p; *e && *e != '\n'; e++) {}
    if (!*e && n == (long)sizeof head - 1) {
      rt_close(fd);
      return -ENOEXEC;  // line too long
    }
    *e = 0;
    while (is_space(*p)) p++;
    char *ie = p;
    while (*ie && !is_space(*ie)) ie++;
    if (ie == p) {
      rt_close(fd);
      return -ENOEXEC;
    }
    char *a = ie;
    while (is_space(*a)) a++;
    char *ae = a + rt_strlen(a);
    while (ae > a && is_space(ae[-1])) ae--;
    *ie = 0;
    *ae = 0;
    rt_memcpy(sh_interp, p, (size_t)(ie - p) + 1);
    rt_memcpy(sh_arg, a, (size_t)(ae - a) + 1);
    rt_close(fd);
    fd = open_exec(AT_FDCWD, sh_interp, 0, host, guest);
    if (fd < 0) return fd;
  }
  long r = check_elf(fd);
  rt_close(fd);
  if (r) return r;

  // Copy everything we need out of the guest's memory.
  size_t argc, envc, bytes = sizeof(struct exec_req) + 4 * sizeof(char *) + rt_strlen(path) * 2 + 512 +
                                rt_strlen(sh_interp) * (size_t)script + rt_strlen(sh_arg);
  if (count_strings(argv, &argc, &bytes) || count_strings(envp, &envc, &bytes)) return -E2BIG;
  size_t page = rt_getauxval(AT_PAGESZ) ? rt_getauxval(AT_PAGESZ) : 4096;
  bytes = (bytes + page - 1) & ~(page - 1);
  long region = rt_mmap(0, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (rt_is_err(region)) return region;
  struct exec_req *q = (struct exec_req *)region;
  q->size = bytes;
  rt_memcpy(q->exe_host, host, rt_strlen(host) + 1);
  rt_memcpy(q->exe_guest, guest, rt_strlen(guest) + 1);
  rt_memcpy(q->execfn, path, rt_strlen(path) + 1);
  const char *base = path;
  for (const char *c = path; *c; c++)
    if (*c == '/') base = c + 1;
  size_t bl = rt_strlen(base);
  if (bl > 15) bl = 15;
  rt_memcpy(q->comm, base, bl);
  q->comm[bl] = 0;

  size_t extra = script ? (sh_arg[0] ? 3 : 2) : 0;  // interp [arg] path replace argv[0]
  char **pv = (char **)q->data;
  q->argv = pv;
  q->envp = pv + extra + argc + 1;
  char *s = (char *)(q->envp + envc + 1);
  size_t k = 0;
  if (script) {
    q->argv[k++] = put(&s, sh_interp);
    if (sh_arg[0]) q->argv[k++] = put(&s, sh_arg);
    q->argv[k++] = put(&s, path);
    for (size_t i = 1; i < argc; i++) q->argv[k++] = put(&s, argv[i]);
  } else {
    for (size_t i = 0; i < argc; i++) q->argv[k++] = put(&s, argv[i]);
  }
  q->argv[k] = 0;
  for (size_t i = 0; i < envc; i++) q->envp[i] = put(&s, envp[i]);
  q->envp[envc] = 0;

  // Keep the mask the guest had when it called execve (minus SIGSYS, which
  // must never be blocked).
  ucontext_t *uc = ucv;
  rt_memcpy(&q->mask, &uc->uc_sigmask, 8);
  q->mask &= ~SIGSYS_BIT;

  rt_call_on_stack(exec_commit, q, exec_stack_top);
}
