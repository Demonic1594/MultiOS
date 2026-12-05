// MultiOS milestone 0 probe.
//
// Checks, on the real phone, that the guest runtime's core technique works:
// in-process syscall interception with seccomp SECCOMP_RET_TRAP + a SIGSYS
// handler, redirecting /system, /vendor and /product into a guest root.
// No root, no ptrace. Also prints device facts the guest runtime depends on.
//
// Build in Termux:  pkg install clang && clang -O2 -o probe probe.c && ./probe
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#ifdef __ANDROID__
#include <sys/system_properties.h>
#endif

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

// ---- per-architecture glue -------------------------------------------------
long raw6(long nr, long a, long b, long c, long d, long e, long f);
extern char stub_start[], stub_end[];

#if defined(__aarch64__)
#define PROBE_ARCH AUDIT_ARCH_AARCH64
#define ARG(uc, i) ((long)(uc)->uc_mcontext.regs[i])
#define SET_RET(uc, v) ((uc)->uc_mcontext.regs[0] = (unsigned long)(v))
__asm__(".text\n.globl raw6\n.type raw6,%function\nraw6:\n"
        " mov x8, x0\n mov x0, x1\n mov x1, x2\n mov x2, x3\n"
        " mov x3, x4\n mov x4, x5\n mov x5, x6\n"
        ".globl stub_start\nstub_start:\n svc #0\n"
        ".globl stub_end\nstub_end:\n ret\n");
#elif defined(__x86_64__)
#define PROBE_ARCH AUDIT_ARCH_X86_64
static const int x86_args[6] = {REG_RDI, REG_RSI, REG_RDX, REG_R10, REG_R8, REG_R9};
#define ARG(uc, i) ((long)(uc)->uc_mcontext.gregs[x86_args[i]])
#define SET_RET(uc, v) ((uc)->uc_mcontext.gregs[REG_RAX] = (long)(v))
__asm__(".text\n.globl raw6\n.type raw6,@function\nraw6:\n"
        " mov %rdi,%rax\n mov %rsi,%rdi\n mov %rdx,%rsi\n mov %rcx,%rdx\n"
        " mov %r8,%r10\n mov %r9,%r8\n mov 8(%rsp),%r9\n"
        ".globl stub_start\nstub_start:\n syscall\n"
        ".globl stub_end\nstub_end:\n ret\n");
#else
#error "probe supports arm64 and x86_64 only"
#endif

// ---- interception ----------------------------------------------------------
// Path-taking syscalls and which argument holds the path. arm64 (phones) only
// has the *at family (path in arg 1); x86_64 also keeps legacy calls (arg 0).
struct trapped_call { int nr, path_arg; };
static const struct trapped_call trapped[] = {
  {__NR_openat, 1}, {__NR_faccessat, 1}, {__NR_newfstatat, 1}, {__NR_readlinkat, 1},
  {__NR_mkdirat, 1}, {__NR_unlinkat, 1},
#ifdef __NR_statx
  {__NR_statx, 1},
#endif
#ifdef __NR_faccessat2
  {__NR_faccessat2, 1},
#endif
#ifdef __x86_64__
  {__NR_open, 0}, {__NR_stat, 0}, {__NR_lstat, 0}, {__NR_access, 0},
  {__NR_readlink, 0}, {__NR_mkdir, 0}, {__NR_unlink, 0},
#endif
};
#define NTRAPPED ((int)(sizeof trapped / sizeof trapped[0]))
static const char *redirected_prefixes[] = {"/system", "/vendor", "/product"};

static char guest_root[4096];
static size_t guest_len;
static volatile long n_intercepted, n_foreign;

static int path_arg_of(long nr) {
  for (int i = 0; i < NTRAPPED; i++) if (trapped[i].nr == nr) return trapped[i].path_arg;
  return -1;
}

static const char *redirect(const char *p, char *buf, size_t cap) {
  if (!p || p[0] != '/') return p;
  for (size_t i = 0; i < sizeof redirected_prefixes / sizeof *redirected_prefixes; i++) {
    size_t n = strlen(redirected_prefixes[i]);
    if (strncmp(p, redirected_prefixes[i], n) == 0 && (p[n] == '/' || p[n] == 0)) {
      size_t len = strlen(p);
      if (guest_len + len + 1 > cap) return p;
      memcpy(buf, guest_root, guest_len);
      memcpy(buf + guest_len, p, len + 1);
      return buf;
    }
  }
  return p;
}

static void on_sigsys(int sig, siginfo_t *si, void *ucv) {
  (void)sig;
  ucontext_t *uc = ucv;
  long nr = si->si_syscall;
  int pa = path_arg_of(nr);
  if (pa < 0) {        // trapped by Android's own app filter, not ours
    n_foreign++;
    SET_RET(uc, -ENOSYS);
    return;
  }
  long a[6];
  for (int i = 0; i < 6; i++) a[i] = ARG(uc, i);
  char buf[8192];
  a[pa] = (long)redirect((const char *)a[pa], buf, sizeof buf);
  n_intercepted++;
  SET_RET(uc, raw6(nr, a[0], a[1], a[2], a[3], a[4], a[5]));
}

static int install_filter(void) {
  uintptr_t s = (uintptr_t)stub_start, e = (uintptr_t)stub_end;
  struct sock_filter f[64];
  int i = 0;
  f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
  f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PROBE_ARCH, 1, 0);
  f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
  f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
  for (int k = 0; k < NTRAPPED; k++)
    f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, trapped[k].nr, (unsigned char)(NTRAPPED - k), 0);
  f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
  // Calls issued from our own stub (the handler re-issuing) pass; all others trap.
  f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer) + 4);
  f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)(s >> 32), 0, 3);
  f[i++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, instruction_pointer));
  f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint32_t)s, 0, 1);
  f[i++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, (uint32_t)e, 0, 1);
  f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP);
  f[i++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
  struct sock_fprog prog = {(unsigned short)i, f};

  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_sigsys;
  sa.sa_flags = SA_SIGINFO;
  if (sigaction(SIGSYS, &sa, NULL)) return -1;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
  return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

// ---- helpers ---------------------------------------------------------------
static int failures;
static void check(int ok, const char *what) {
  printf("  [%s] %s\n", ok ? "PASS" : "FAIL", what);
  if (!ok) failures++;
}

static void print_status_lines(const char *label) {
  FILE *f = fopen("/proc/self/status", "r");
  char line[256];
  if (!f) return;
  while (fgets(line, sizeof line, f))
    if (!strncmp(line, "Seccomp", 7) || !strncmp(line, "TracerPid", 9))
      printf("  %s %s", label, line);
  fclose(f);
}

static void write_file(const char *path, const char *text) {
  FILE *f = fopen(path, "w");
  if (!f) { perror(path); exit(1); }
  fputs(text, f);
  fclose(f);
}

static double bench_ns(const char *path, int n) {
  struct timespec a, b;
  clock_gettime(CLOCK_MONOTONIC, &a);
  for (int i = 0; i < n; i++) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) { perror(path); exit(1); }
    close(fd);
  }
  clock_gettime(CLOCK_MONOTONIC, &b);
  return ((b.tv_sec - a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec)) / n;
}

int main(int argc, char **argv) {
  int n = argc > 1 ? atoi(argv[1]) : 100000;

  // Guest root: ./probe-guest/{system,vendor,product}
  mkdir("probe-guest", 0755);
  mkdir("probe-guest/system", 0755);
  mkdir("probe-guest/vendor", 0755);
  mkdir("probe-guest/product", 0755);
  const char *guest_prop = "ro.product.model=GuestPhone\nro.build.version.release=12\n";
  write_file("probe-guest/system/build.prop", guest_prop);
  write_file("probe-guest/system/guest_only_marker", "x");
  if (!realpath("probe-guest", guest_root)) { perror("realpath"); return 1; }
  guest_len = strlen(guest_root);
  char guest_build_prop[8192];
  snprintf(guest_build_prop, sizeof guest_build_prop, "%s/system/build.prop", guest_root);

  puts("== Device facts ==");
  struct utsname u;
  uname(&u);
  printf("  arch %s, kernel %s\n", u.machine, u.release);
  printf("  page size %ld bytes, %ld CPUs\n", sysconf(_SC_PAGESIZE), sysconf(_SC_NPROCESSORS_ONLN));
#ifdef __ANDROID__
  char v[PROP_VALUE_MAX];
  __system_property_get("ro.build.version.sdk", v);   printf("  Android SDK %s\n", v);
  __system_property_get("ro.product.model", v);       printf("  model %s\n", v);
  __system_property_get("ro.product.cpu.abilist", v); printf("  ABIs %s\n", v);
#endif
  char ctx[256] = "(unreadable)";
  FILE *cf = fopen("/proc/self/attr/current", "r");
  if (cf) { if (!fgets(ctx, sizeof ctx, cf)) strcpy(ctx, "(empty)"); fclose(cf); }
  printf("  SELinux context %s%s", ctx, strchr(ctx, '\n') ? "" : "\n");
  print_status_lines("before:");

  double base = bench_ns(guest_build_prop, n);

  puts("== Installing interceptor ==");
  if (install_filter()) { printf("  [FAIL] seccomp filter refused: %s\n", strerror(errno)); return 1; }
  puts("  [PASS] seccomp filter installed (stacks on any filter the app already has)");
  print_status_lines("after: ");

  puts("== Redirection ==");
  char line[256] = {0};
  FILE *fp = fopen("/system/build.prop", "r");
  check(fp && fgets(line, sizeof line, fp) && strstr(line, "GuestPhone"),
        "libc fopen(/system/build.prop) reads the guest copy");
  if (fp) fclose(fp);

  int fd = syscall(__NR_openat, AT_FDCWD, "/system/build.prop", O_RDONLY);
  ssize_t k = fd >= 0 ? read(fd, line, sizeof line - 1) : -1;
  if (fd >= 0) close(fd);
  line[k > 0 ? k : 0] = 0;
  check(k > 0 && strstr(line, "GuestPhone"), "raw syscall(openat) bypassing libc is caught too");

  struct stat st;
  check(stat("/system/build.prop", &st) == 0 && st.st_size == (off_t)strlen(guest_prop),
        "stat(/system/build.prop) reports the guest file's size");
  check(access("/system/guest_only_marker", F_OK) == 0,
        "access() sees a file that exists only in the guest");
  fd = open("/proc/self/status", O_RDONLY);
  check(fd >= 0, "paths outside the guest are untouched");
  if (fd >= 0) close(fd);

  puts("== Cost ==");
  double trapped_ns = bench_ns("/system/build.prop", n);
  printf("  open+close direct     : %7.0f ns\n", base);
  printf("  open+close intercepted: %7.0f ns  (+%.0f ns per intercepted call)\n", trapped_ns, trapped_ns - base);
  printf("  intercepted calls: %ld, calls trapped by Android's own filter: %ld\n", n_intercepted, n_foreign);

  printf("\n%s\n", failures ? "RESULT: FAIL" : "RESULT: PASS - interception works on this device");
  return failures != 0;
}
