// Syscall interception: seccomp SECCOMP_RET_TRAP + a SIGSYS handler that
// rewrites paths so the guest sees its own root ("/" = the guest tree), and
// re-issues the call from the trusted stub. Technique proven in M0
// (probe/probe.c, docs/results/M0.md); this is the runtime version.
//
// Everything here can run after the guest's libc has taken over the thread
// pointer, so it is written freestanding: no errno, no libc calls (except in
// rt_intercept_install, which runs before the guest starts), no stack
// protector. See rt.h.
#define _GNU_SOURCE
#include "binder_proto.h"
#include "rt.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

// SECCOMP_RET_DATA we attach to our traps; the kernel hands it back in
// si_errno, which tells our traps apart from ones raised by another filter
// (e.g. Android's own app filter).
#define RT_TRAP_DATA 0x4d4f

#define RT_NOSSP __attribute__((no_stack_protector))

#if defined(__aarch64__)
#define RT_AUDIT_ARCH AUDIT_ARCH_AARCH64
#define ARG(uc, i) ((long)(uc)->uc_mcontext.regs[i])
#define SET_RET(uc, v) ((uc)->uc_mcontext.regs[0] = (unsigned long)(v))
#elif defined(__x86_64__)
#define RT_AUDIT_ARCH AUDIT_ARCH_X86_64
static const int x86_args[6] = {REG_RDI, REG_RSI, REG_RDX, REG_R10, REG_R8, REG_R9};
#define ARG(uc, i) ((long)(uc)->uc_mcontext.gregs[x86_args[i]])
#define SET_RET(uc, v) ((uc)->uc_mcontext.gregs[REG_RAX] = (long)(v))
#endif

// Syscalls we trap. Every entry must be handled in dispatch().
static const int trapped[] = {
  // Hot first: the filter is a linear scan.
  __NR_openat, __NR_newfstatat, __NR_faccessat, __NR_readlinkat,
  __NR_rt_sigprocmask, __NR_rt_sigaction, __NR_getcwd,
#ifdef __NR_statx
  __NR_statx,
#endif
#ifdef __NR_faccessat2
  __NR_faccessat2,
#endif
#ifdef __NR_openat2
  __NR_openat2,
#endif
#ifdef __NR_fchmodat2
  __NR_fchmodat2,
#endif
  __NR_mkdirat, __NR_unlinkat, __NR_mknodat, __NR_fchmodat, __NR_fchownat,
  __NR_utimensat, __NR_inotify_add_watch, __NR_name_to_handle_at,
  __NR_renameat2, __NR_linkat, __NR_symlinkat,
#ifdef __NR_renameat
  __NR_renameat,
#endif
  __NR_truncate, __NR_chdir, __NR_chroot, __NR_statfs, __NR_acct,
  __NR_getxattr, __NR_lgetxattr, __NR_setxattr, __NR_lsetxattr,
  __NR_listxattr, __NR_llistxattr, __NR_removexattr, __NR_lremovexattr,
  __NR_execve, __NR_execveat,
  // credentials (cred.c)
  __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid, __NR_getresuid,
  __NR_getresgid, __NR_getgroups, __NR_setuid, __NR_setgid, __NR_setreuid,
  __NR_setregid, __NR_setresuid, __NR_setresgid, __NR_setgroups,
  __NR_setfsuid, __NR_setfsgid,
#ifdef __x86_64__
  __NR_open, __NR_creat, __NR_stat, __NR_lstat, __NR_access, __NR_readlink,
  __NR_mkdir, __NR_rmdir, __NR_unlink, __NR_rename, __NR_link, __NR_symlink,
  __NR_chmod, __NR_chown, __NR_lchown, __NR_utime, __NR_utimes, __NR_futimesat,
  __NR_mknod, __NR_uselib, __NR_vfork,
#endif
};
// Also trapped, by a separate rule: clone() with CLONE_VFORK.
#define NTRAPPED ((int)(sizeof trapped / sizeof trapped[0]))

// Paths that stay on the host: the kernel's views, which the guest shares...
static const char *const host_prefixes[] = {"/proc", "/sys", "/dev"};
// ...except the parts that are Android userspace, which belong to the guest:
// its system properties, init's sockets (property service, logd...) and
// binder (emulated: see binder_dev). Until the runtime provides them they
// simply don't exist; the guest must never read the host's properties or
// reach the host's services. /sys/fs/selinux is the guest's too: a view
// tools/mkguest.py writes into the guest tree (SELinux present, permissive,
// allowing everything; the host's policy is not the guest's), completed by
// selinuxfs_open() and the statfs magic below.
static const char *const guest_dev[] = {
  "/dev/__properties__", "/dev/socket", "/dev/binder", "/dev/hwbinder",
  "/dev/vndbinder", "/dev/binderfs", "/sys/fs/selinux",
};
// The binder devices, opened through the binder emulation (binder.c). Other
// calls on these paths (stat, access) see /dev/null, a character device.
static const struct { const char *path; int ctx; } binder_dev[] = {
  {"/dev/binder", MB_CTX_BINDER}, {"/dev/hwbinder", MB_CTX_HWBINDER},
  {"/dev/vndbinder", MB_CTX_VNDBINDER}, {"/dev/binderfs/binder", MB_CTX_BINDER},
  {"/dev/binderfs/hwbinder", MB_CTX_HWBINDER}, {"/dev/binderfs/vndbinder", MB_CTX_VNDBINDER},
};
// What a process's SELinux context (/proc/<pid>/attr/current) reads as. Not
// the host's (that would give away the app sandbox), and some guest code
// aborts if it reads nothing (servicemanager's getcon).
static const char guest_secontext[] = "u:r:kernel:s0";
#define SELINUXFS "/sys/fs/selinux"
#define SELINUX_MAGIC 0xf97cff8cUL

static struct rt_guest G;
volatile long rt_n_trapped, rt_n_foreign;

// The guest's own idea of its SIGSYS disposition (kernel struct sigaction:
// handler, flags, restorer, mask). The real one stays ours.
#define KSA_SIZE 32
#define KSA_MASK_OFF 24
#define SIGSYS_BIT (1ULL << (SIGSYS - 1))
static unsigned char guest_sigsys[KSA_SIZE];

// ---- freestanding helpers -----------------------------------------------------
RT_NOSSP static size_t slen(const char *s) {
  size_t n = 0;
  while (s[n]) n++;
  return n;
}
RT_NOSSP static void mcopy(void *d, const void *s, size_t n) {
  unsigned char *dd = d;
  const unsigned char *ss = s;
  while (n--) *dd++ = *ss++;
}
RT_NOSSP static void mmove_down(char *d, const char *s, size_t n) {  // d < s
  while (n--) *d++ = *s++;
}
RT_NOSSP static int mequal(const char *a, const char *b, size_t n) {
  while (n--) if (*a++ != *b++) return 0;
  return 1;
}
// p begins with the path component(s) pre ("/proc" matches "/proc", "/proc/x").
RT_NOSSP static int has_prefix(const char *p, const char *pre) {
  size_t n = slen(pre);
  return mequal(p, pre, n) && (p[n] == '/' || p[n] == 0);
}

// Drop leading "//", "/." and "/.." components: the guest's "/" is its root,
// and ".." at the root stays at the root. (".." deeper in a path is left to
// the kernel; escaping through it is a known M1 gap, see docs.)
RT_NOSSP static const char *strip_lead(const char *p) {
  for (;;) {
    if (p[0] == '/' && p[1] == '/') { p++; continue; }
    if (p[0] == '/' && p[1] == '.' && (p[2] == '/' || p[2] == 0)) {
      if (!p[2]) return "/";
      p += 2;
      continue;
    }
    if (p[0] == '/' && p[1] == '.' && p[2] == '.' && (p[3] == '/' || p[3] == 0)) {
      if (!p[3]) return "/";
      p += 3;
      continue;
    }
    return p;
  }
}

// "/proc/self/exe", "/proc/thread-self/exe" or "/proc/<our pid>/exe".
RT_NOSSP static int is_proc_exe(const char *p) {
  if (!mequal(p, "/proc/", 6)) return 0;
  p += 6;
  if (mequal(p, "self/exe", 9) || mequal(p, "thread-self/exe", 16)) return 1;
  long pid = 0;
  if (*p < '0' || *p > '9') return 0;
  while (*p >= '0' && *p <= '9') pid = pid * 10 + (*p++ - '0');
  return mequal(p, "/exe", 5) && pid == rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
}

RT_NOSSP static int seq(const char *a, const char *b) {
  while (*a && *a == *b) a++, b++;
  return *a == *b;
}

// The binder context a path opens, or -1.
RT_NOSSP static int binder_ctx(const char *p) {
  if (!p || p[0] != '/' || rt_binder_ctl < 0) return -1;
  p = strip_lead(p);
  for (size_t i = 0; i < sizeof binder_dev / sizeof *binder_dev; i++)
    if (seq(p, binder_dev[i].path)) return binder_dev[i].ctx;
  return -1;
}

// /proc/<...>/attr/<name>: an LSM attribute file.
RT_NOSSP static int is_lsm_attr(const char *p) {
  if (!p || p[0] != '/') return 0;
  p = strip_lead(p);
  if (!mequal(p, "/proc/", 6)) return 0;
  const char *last = 0;
  for (const char *c = p; *c; c++)
    if (*c == '/') last = c;
  return last - p >= 11 && mequal(last - 5, "/attr/", 6) && last[1];
}

RT_NOSSP static long open_lsm_attr(long flags) {
  long cloexec = (flags & O_CLOEXEC) ? 1 /* MFD_CLOEXEC */ : 0;
  if ((flags & O_ACCMODE) != O_RDONLY)  // setcon & co. succeed and change nothing
    return rt_syscall(__NR_openat, AT_FDCWD, (long)"/dev/null", flags & (O_ACCMODE | O_CLOEXEC), 0, 0, 0);
  long fd = rt_syscall(__NR_memfd_create, (long)"attr", cloexec, 0, 0, 0, 0);
  if (fd < 0) return fd;
  rt_syscall(__NR_write, fd, (long)guest_secontext, sizeof guest_secontext, 0, 0, 0);  // with the NUL, as the kernel's
  rt_syscall(__NR_lseek, fd, 0, SEEK_SET, 0, 0, 0);
  return fd;
}

// A path in the guest's selinuxfs: the part after SELINUXFS ("" for the
// directory itself), or NULL.
RT_NOSSP static const char *in_selinuxfs(const char *p) {
  if (!p || p[0] != '/') return 0;
  p = strip_lead(p);
  return has_prefix(p, SELINUXFS) ? p + sizeof SELINUXFS - 1 : 0;
}

// Opens in selinuxfs that its files on disk can't serve. `access` is a
// transaction file: libselinux writes "scon tcon class" and reads the
// decision back from the same fd. Here it is a memfd of blanks ending in
// "allow everything" (in the kernel's format: allowed decided auditallow
// auditdeny seqno flags); the query overwrites the start and the read that
// follows skips blanks to the answer. Other writes (setenforce, context
// checks, policy loads) succeed and change nothing. Returns -ENOENT to let
// the open go to the file.
RT_NOSSP static long selinuxfs_open(const char *rest, long flags) {
  if (seq(rest, "/null")) return rt_syscall(__NR_openat, AT_FDCWD, (long)"/dev/null", flags, 0, 0, 0);
  if ((flags & O_ACCMODE) == O_RDONLY) return -ENOENT;
  if (!seq(rest, "/access"))
    return rt_syscall(__NR_openat, AT_FDCWD, (long)"/dev/null", flags & (O_ACCMODE | O_CLOEXEC), 0, 0, 0);
  static const char answer[] = "ffffffff ffffffff 0 ffffffff 1 0\n";
  char blanks[1024];
  for (size_t i = 0; i < sizeof blanks; i++) blanks[i] = ' ';
  long fd = rt_syscall(__NR_memfd_create, (long)"selinux-access", (flags & O_CLOEXEC) ? 1 : 0, 0, 0, 0, 0);
  if (fd < 0) return fd;
  rt_syscall(__NR_write, fd, (long)blanks, sizeof blanks, 0, 0, 0);
  rt_syscall(__NR_write, fd, (long)answer, sizeof answer - 1, 0, 0, 0);
  rt_syscall(__NR_lseek, fd, 0, SEEK_SET, 0, 0, 0);
  return fd;
}

// Map one guest path. virt: apply /proc/self/exe virtualization (not for
// symlink targets). Returns p, buf, G.exe_host, or NULL if too long.
RT_NOSSP static const char *map_path(const char *p, char *buf, size_t cap, int virt) {
  if (!p || p[0] != '/') return p;
  p = strip_lead(p);
  if (virt && is_proc_exe(p)) return G.exe_host;
  if (virt && binder_ctx(p) >= 0) return "/dev/null";
  int guest = 0;
  for (size_t i = 0; i < sizeof guest_dev / sizeof *guest_dev; i++)
    if (has_prefix(p, guest_dev[i])) guest = 1;
  for (size_t i = 0; !guest && i < sizeof host_prefixes / sizeof *host_prefixes; i++)
    if (has_prefix(p, host_prefixes[i])) return p;
  size_t n = slen(p);
  if (G.root_len + n + 1 > cap) return NULL;
  mcopy(buf, G.root, G.root_len);
  mcopy(buf + G.root_len, p, n + 1);
  return buf;
}

const char *rt_map_path(const char *p, char *buf, size_t cap) { return map_path(p, buf, cap, 1); }

// Host path -> guest path, in place, for results the kernel hands back
// (readlink targets, getcwd). Paths outside the guest root are left as is.
RT_NOSSP long rt_unmap_path(char *s, long len) {
  long r = (long)G.root_len;
  if (len < r || !mequal(s, G.root, (size_t)r) || (len > r && s[r] != '/')) return len;
  if (len == r) { s[0] = '/'; return 1; }
  mmove_down(s, s + r, (size_t)(len - r));
  return len - r;
}

RT_NOSSP void rt_set_exe(const char *guest, const char *host) {
  size_t g = slen(guest), h = slen(host);
  if (g >= sizeof G.exe_guest || h >= sizeof G.exe_host) return;
  mcopy(G.exe_guest, guest, g + 1);
  mcopy(G.exe_host, host, h + 1);
}

RT_NOSSP void rt_reset_guest_sigsys(void) {
  void *h;
  mcopy(&h, guest_sigsys, sizeof h);
  for (int i = 0; i < KSA_SIZE; i++) guest_sigsys[i] = 0;
  if (h == (void *)SIG_IGN) mcopy(guest_sigsys, &h, sizeof h);
}

// ---- syscall emulation ----------------------------------------------------------
#define BUFSZ (RT_ROOT_MAX + RT_PATH_MAX)

RT_NOSSP static long do_readlink(long dirfd, const char *path, char *ubuf, long usz, char *b1, char *b2) {
  if (usz <= 0) return -EINVAL;
  long r;
  if (path && path[0] == '/' && is_proc_exe(strip_lead(path))) {
    r = (long)slen(G.exe_guest);
    mcopy(b2, G.exe_guest, (size_t)r);
  } else {
    const char *m = map_path(path, b1, BUFSZ, 0);
    if (path && !m) return -ENAMETOOLONG;
    r = rt_syscall(__NR_readlinkat, dirfd, (long)m, (long)b2, BUFSZ, 0, 0);
    if (r < 0) return r;
    r = rt_unmap_path(b2, r);
  }
  if (r > usz) r = usz;
  mcopy(ubuf, b2, (size_t)r);
  return r;
}

RT_NOSSP static long do_getcwd(char *ubuf, long usz, char *b) {
  long r = rt_syscall(__NR_getcwd, (long)b, BUFSZ, 0, 0, 0, 0);
  if (r < 0) return r;
  long len = rt_unmap_path(b, r - 1);  // r counts the NUL
  b[len] = 0;
  if (len + 1 > usz) return -ERANGE;
  mcopy(ubuf, b, (size_t)len + 1);
  return len + 1;
}

RT_NOSSP static long dispatch(long nr, long a[6], void *uc) {
  char b1[BUFSZ], b2[BUFSZ];
  const char *m;
#define MAP(i, buf)                                                     \
  do {                                                                  \
    m = map_path((const char *)a[i], buf, BUFSZ, 1);                    \
    if (a[i] && !m) return -ENAMETOOLONG;                               \
    a[i] = (long)m;                                                     \
  } while (0)
#define MAP_TARGET(i, buf)                                              \
  do {                                                                  \
    m = map_path((const char *)a[i], buf, BUFSZ, 0);                    \
    if (a[i] && !m) return -ENAMETOOLONG;                               \
    a[i] = (long)m;                                                     \
  } while (0)

  switch (nr) {
    case __NR_getuid: case __NR_geteuid: case __NR_getgid: case __NR_getegid:
    case __NR_getresuid: case __NR_getresgid: case __NR_getgroups:
    case __NR_setuid: case __NR_setgid: case __NR_setreuid: case __NR_setregid:
    case __NR_setresuid: case __NR_setresgid: case __NR_setgroups:
    case __NR_setfsuid: case __NR_setfsgid:
      return rt_cred_call(nr, a);
    // fds in the runtime's range (the filter traps these calls only for them)
    case __NR_ioctl:
      return rt_binder_ioctl((long)(unsigned int)a[0], (unsigned long)(unsigned int)a[1], a[2]);
    case __NR_mmap:
      if (a[3] & MAP_ANONYMOUS) break;
      a[4] = (long)(unsigned int)a[4];
      return rt_binder_mmap(a);
    case __NR_close:
      return rt_binder_close((long)(unsigned int)a[0]);
#ifdef __NR_close_range
    case __NR_close_range:
      return rt_binder_close_range((unsigned int)a[0], (unsigned int)a[1], a[2]);
#endif
    case __NR_dup3:
#ifdef __x86_64__
    case __NR_dup2:
#endif
      a[0] = (long)(unsigned int)a[0];
      a[1] = (long)(unsigned int)a[1];
      return rt_binder_dup(nr, a);

    case __NR_openat:
      if (binder_ctx((const char *)a[1]) >= 0) return rt_binder_open(binder_ctx((const char *)a[1]), a[2]);
      if (is_lsm_attr((const char *)a[1])) return open_lsm_attr(a[2]);
      if (in_selinuxfs((const char *)a[1])) {
        long r = selinuxfs_open(in_selinuxfs((const char *)a[1]), a[2]);
        if (r != -ENOENT) return r;
      }
      MAP(1, b1);
      break;
#ifdef __x86_64__
    case __NR_open:
      if (binder_ctx((const char *)a[0]) >= 0) return rt_binder_open(binder_ctx((const char *)a[0]), a[1]);
      if (is_lsm_attr((const char *)a[0])) return open_lsm_attr(a[1]);
      if (in_selinuxfs((const char *)a[0])) {
        long r = selinuxfs_open(in_selinuxfs((const char *)a[0]), a[1]);
        if (r != -ENOENT) return r;
      }
      MAP(0, b1);
      break;
#endif

    case __NR_readlinkat:
      return do_readlink(a[0], (const char *)a[1], (char *)a[2], a[3], b1, b2);
    case __NR_getcwd:
      return do_getcwd((char *)a[0], a[1], b1);

    case __NR_rt_sigaction:
      if (a[0] == SIGSYS && a[3] == 8) {  // keep SIGSYS ours; remember the guest's wish
        if (a[2]) mcopy((void *)a[2], guest_sigsys, KSA_SIZE);
        if (a[1]) mcopy(guest_sigsys, (const void *)a[1], KSA_SIZE);
        return 0;
      }
      if (a[1] && a[3] == 8) {  // never let a handler run with SIGSYS blocked
        unsigned long long mask;
        mcopy(&mask, (const char *)a[1] + KSA_MASK_OFF, 8);
        if (mask & SIGSYS_BIT) {
          mcopy(b1, (const void *)a[1], KSA_SIZE);
          mask &= ~SIGSYS_BIT;
          mcopy(b1 + KSA_MASK_OFF, &mask, 8);
          a[1] = (long)b1;
        }
      }
      break;
    case __NR_rt_sigprocmask:
      // A trap while SIGSYS is blocked makes the kernel kill the process, so
      // the guest may not block it. (Its other signals are untouched.)
      if (a[1] && (a[0] == SIG_BLOCK || a[0] == SIG_SETMASK) && a[3] == 8) {
        unsigned long long mask;
        mcopy(&mask, (const void *)a[1], 8);
        if (mask & SIGSYS_BIT) {
          mask &= ~SIGSYS_BIT;
          mcopy(b1, &mask, 8);
          a[1] = (long)b1;
        }
      }
      break;

    case __NR_execve:  // never returns on success (exec.c)
      return rt_exec(AT_FDCWD, (const char *)a[0], (char *const *)a[1], (char *const *)a[2], 0, uc);
    case __NR_execveat:
      return rt_exec(a[0], (const char *)a[1], (char *const *)a[2], (char *const *)a[3], a[4], uc);

    // vfork: the child shares the parent's memory until it execs, but our
    // exec replaces the memory image in place, which would destroy the
    // parent's. Make it a fork (the child gets a copy; the parent just doesn't
    // wait). Only for clones without a new stack: a child started on a new
    // stack would resume inside this handler on that stack.
    case __NR_clone:
      if (a[1]) return -ENOSYS;
      a[0] &= ~(long)(CLONE_VM | CLONE_VFORK);
      break;
#ifdef __x86_64__
    // As clone(SIGCHLD), the way bionic's fork() does it: Android's x86_64
    // app seccomp filter traps the legacy fork syscall (bionic's
    // SECCOMP_ALLOWLIST_APP.TXT allows it on 32-bit only).
    case __NR_vfork:
      nr = __NR_clone;
      a[0] = SIGCHLD;
      a[1] = a[2] = a[3] = a[4] = a[5] = 0;
      break;
#endif

    case __NR_newfstatat: case __NR_faccessat:
    case __NR_mkdirat: case __NR_unlinkat: case __NR_mknodat: case __NR_fchmodat:
    case __NR_fchownat: case __NR_utimensat: case __NR_inotify_add_watch:
    case __NR_name_to_handle_at:
#ifdef __NR_statx
    case __NR_statx:
#endif
#ifdef __NR_faccessat2
    case __NR_faccessat2:
#endif
#ifdef __NR_openat2
    case __NR_openat2:
#endif
#ifdef __NR_fchmodat2
    case __NR_fchmodat2:
#endif
#ifdef __x86_64__
    case __NR_futimesat:
#endif
      MAP(1, b1);
      break;

    case __NR_renameat2: case __NR_linkat:
#ifdef __NR_renameat
    case __NR_renameat:
#endif
      MAP(1, b1);
      MAP(3, b2);
      break;
    case __NR_symlinkat:  // (target, newdirfd, linkpath)
      MAP_TARGET(0, b1);
      MAP(2, b2);
      break;

    case __NR_statfs:
      if (in_selinuxfs((const char *)a[0])) {
        MAP(0, b1);
        long r = rt_syscall(nr, a[0], a[1], 0, 0, 0, 0);
        if (r == 0) {
          unsigned long magic = SELINUX_MAGIC;  // f_type, the first field
          mcopy((void *)a[1], &magic, sizeof magic);
        }
        return r;
      }
      MAP(0, b1);
      break;
    case __NR_truncate: case __NR_chdir: case __NR_chroot:
    case __NR_acct: case __NR_getxattr: case __NR_lgetxattr: case __NR_setxattr:
    case __NR_lsetxattr: case __NR_listxattr: case __NR_llistxattr:
    case __NR_removexattr: case __NR_lremovexattr:
#ifdef __x86_64__
    case __NR_creat: case __NR_stat: case __NR_lstat:
    case __NR_access: case __NR_mkdir: case __NR_rmdir: case __NR_unlink:
    case __NR_chmod: case __NR_chown: case __NR_lchown: case __NR_utime:
    case __NR_utimes: case __NR_mknod: case __NR_uselib:
#endif
      MAP(0, b1);
      break;

#ifdef __x86_64__
    case __NR_readlink:
      return do_readlink(AT_FDCWD, (const char *)a[0], (char *)a[1], a[2], b1, b2);
    case __NR_rename: case __NR_link:
      MAP(0, b1);
      MAP(1, b2);
      break;
    case __NR_symlink:  // (target, linkpath)
      MAP_TARGET(0, b1);
      MAP(1, b2);
      break;
#endif
  }
  return rt_syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
#undef MAP
#undef MAP_TARGET
}

// A SIGSYS that is not one of our traps (raise/kill, or a trap from another
// filter): give the guest what it asked for.
RT_NOSSP static void forward_sigsys(int sig, siginfo_t *si, void *uc) {
  void *h;
  unsigned long flags;
  mcopy(&h, guest_sigsys, sizeof h);
  mcopy(&flags, guest_sigsys + 8, sizeof flags);
  if (h == (void *)SIG_IGN) return;
  if (h == (void *)SIG_DFL) {
    unsigned char dfl[KSA_SIZE] = {0};
    rt_syscall(__NR_rt_sigaction, SIGSYS, (long)dfl, 0, 8, 0, 0);
    // Delivered with the default action (terminate), as it would have been
    // without us.
    rt_syscall(__NR_tgkill, rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0),
               rt_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0), SIGSYS, 0, 0, 0);
    return;
  }
  if (flags & SA_SIGINFO)
    ((void (*)(int, siginfo_t *, void *))h)(sig, si, uc);
  else
    ((void (*)(int))h)(sig);
}

RT_NOSSP static void on_sigsys(int sig, siginfo_t *si, void *ucv) {
  ucontext_t *uc = ucv;
  if (si->si_code != SYS_SECCOMP) {
    forward_sigsys(sig, si, ucv);
    return;
  }
  if (si->si_errno != RT_TRAP_DATA) {  // trapped by a filter that isn't ours
    rt_n_foreign++;
    SET_RET(uc, -ENOSYS);
    return;
  }
  long a[6];
  for (int i = 0; i < 6; i++) a[i] = ARG(uc, i);
  rt_n_trapped++;
  SET_RET(uc, dispatch(si->si_syscall, a, ucv));
}

// ---- the filter ------------------------------------------------------------------
// A small BPF assembler: jumps go to a relative offset or to one of two
// labels, resolved at the end.
#define BPF_MAX 192
#define TO_ALLOW 0x1000  // let the call through
#define TO_CHECK 0x2000  // trap it, unless it comes from our stub
struct bpf {
  struct sock_filter f[BPF_MAX];
  int jt[BPF_MAX], jf[BPF_MAX];
  int n;
};
static void bpf_op(struct bpf *b, uint16_t code, uint32_t k, int jt, int jf) {
  if (b->n < BPF_MAX) {
    b->f[b->n] = (struct sock_filter)BPF_JUMP(code, k, 0, 0);
    b->jt[b->n] = jt;
    b->jf[b->n] = jf;
  }
  b->n++;
}
#define LD(off) bpf_op(b, BPF_LD | BPF_W | BPF_ABS, (off), 0, 0)
#define RET(v) bpf_op(b, BPF_RET | BPF_K, (v), 0, 0)
#define JEQ(k, t, f) bpf_op(b, BPF_JMP | BPF_JEQ | BPF_K, (k), (t), (f))
#define JGE(k, t, f) bpf_op(b, BPF_JMP | BPF_JGE | BPF_K, (k), (t), (f))
#define JGT(k, t, f) bpf_op(b, BPF_JMP | BPF_JGT | BPF_K, (k), (t), (f))
#define JSET(k, t, f) bpf_op(b, BPF_JMP | BPF_JSET | BPF_K, (k), (t), (f))
// The low 32 bits of argument i (int arguments; both arches are little-endian).
#define ARG_LO(i) (offsetof(struct seccomp_data, args) + 8 * (i))

static int bpf_link(struct bpf *b, int allow, int check) {
  if (b->n > BPF_MAX) return -1;
  for (int i = 0; i < b->n; i++) {
    if (BPF_CLASS(b->f[i].code) != BPF_JMP) continue;
    int *j[2] = {&b->jt[i], &b->jf[i]};
    unsigned char *out[2] = {&b->f[i].jt, &b->f[i].jf};
    for (int k = 0; k < 2; k++) {
      int to = *j[k] == TO_ALLOW ? allow : *j[k] == TO_CHECK ? check : i + 1 + *j[k];
      int off = to - (i + 1);
      if (off < 0 || off > 255) return -1;
      *out[k] = (unsigned char)off;
    }
  }
  return 0;
}

// Trap call nr when its argument arg (an fd) is in [lo, hi).
static void fd_rule(struct bpf *b, int nr, int arg, uint32_t lo, uint32_t hi) {
  JEQ((uint32_t)nr, 0, 3);
  LD(ARG_LO(arg));
  JGE(lo, 0, TO_ALLOW);
  JGE(hi, TO_ALLOW, TO_CHECK);
}

int rt_intercept_install(const struct rt_guest *g) {
  memcpy(&G, g, sizeof G);

  uintptr_t s = (uintptr_t)rt_stub_start, e = (uintptr_t)rt_stub_end;
  static struct bpf bb;
  struct bpf *b = &bb;
  b->n = 0;
  LD(offsetof(struct seccomp_data, arch));
  JEQ(RT_AUDIT_ARCH, 1, 0);
  RET(SECCOMP_RET_KILL_PROCESS);
  LD(offsetof(struct seccomp_data, nr));
#ifdef __x86_64__
  // x32 syscalls (nr | 0x40000000) would slip past the rules below.
  JGE(0x40000000, 0, 1);
  RET(SECCOMP_RET_KILL_PROCESS);
#endif
  // clone(): trap only with CLONE_VFORK (flags are argument 0 on both arches).
  JEQ(__NR_clone, 0, 2);
  LD(ARG_LO(0));
  JSET(CLONE_VFORK, TO_CHECK, TO_ALLOW);
  if (rt_binder_ctl >= 0) {
    uint32_t lo = (uint32_t)rt_fd_base, hi = lo + RT_FD_SPAN;
    fd_rule(b, __NR_ioctl, 0, lo, hi);
    fd_rule(b, __NR_mmap, 4, lo, hi);  // fd -1 (anonymous) is above the range
    fd_rule(b, __NR_close, 0, lo, hi);
    fd_rule(b, __NR_dup3, 1, lo, hi);
#ifdef __x86_64__
    fd_rule(b, __NR_dup2, 1, lo, hi);
#endif
#ifdef __NR_close_range
    // close_range(first, last): trap if it reaches into the range.
    JEQ(__NR_close_range, 0, 4);
    LD(ARG_LO(1));
    JGE(lo, 0, TO_ALLOW);
    LD(ARG_LO(0));
    JGE(hi, TO_ALLOW, TO_CHECK);
#endif
  }
  for (int k = 0; k < NTRAPPED; k++) JEQ((uint32_t)trapped[k], TO_CHECK, 0);
  int allow = b->n;
  RET(SECCOMP_RET_ALLOW);
  // Calls issued from our stub (the handler re-issuing) pass; all others trap.
  int check = b->n;
  LD(offsetof(struct seccomp_data, instruction_pointer) + 4);
  JEQ((uint32_t)(s >> 32), 0, 3);
  LD(offsetof(struct seccomp_data, instruction_pointer));
  JGE((uint32_t)s, 0, 1);
  JGT((uint32_t)e, 0, 1);
  RET(SECCOMP_RET_TRAP | RT_TRAP_DATA);
  RET(SECCOMP_RET_ALLOW);
  if (bpf_link(b, allow, check)) {
    errno = E2BIG;
    return -1;
  }
  struct sock_fprog prog = {(unsigned short)b->n, b->f};

  // SA_NODEFER: a guest signal handler that runs while we are in the handler
  // (during a blocking binder call, say) may make trapped calls itself; with
  // SIGSYS blocked, the kernel would kill the process instead.
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_sigsys;
  sa.sa_flags = SA_SIGINFO | SA_NODEFER;
  if (sigaction(SIGSYS, &sa, NULL)) return -1;
  sigset_t unblock;
  sigemptyset(&unblock);
  sigaddset(&unblock, SIGSYS);
  if (sigprocmask(SIG_UNBLOCK, &unblock, NULL)) return -1;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}
