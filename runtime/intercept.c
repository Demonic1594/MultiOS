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

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#ifndef SYS_SECCOMP
#define SYS_SECCOMP 1
#endif
#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif
#ifndef SO_PEERSEC
#define SO_PEERSEC 31
#endif
#ifndef SO_DOMAIN
#define SO_DOMAIN 39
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
  __NR_openat, __NR_newfstatat, __NR_fstat, __NR_faccessat, __NR_readlinkat,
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
  __NR_truncate, __NR_fchmod, __NR_chdir, __NR_chroot, __NR_statfs, __NR_acct,
  __NR_getxattr, __NR_lgetxattr, __NR_setxattr, __NR_lsetxattr,
  __NR_listxattr, __NR_llistxattr, __NR_removexattr, __NR_lremovexattr,
  __NR_execve, __NR_execveat,
  // credentials (cred.c)
  __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid, __NR_getresuid,
  __NR_getresgid, __NR_getgroups, __NR_setuid, __NR_setgid, __NR_setreuid,
  __NR_setregid, __NR_setresuid, __NR_setresgid, __NR_setgroups,
  __NR_setfsuid, __NR_setfsgid, __NR_capget, __NR_capset,
  // what init does as root (docs/M2b.md)
  __NR_fchown, __NR_fgetxattr, __NR_fsetxattr, __NR_fremovexattr, __NR_mount,
  __NR_umount2, __NR_unshare, __NR_setns, __NR_bind, __NR_connect,
  __NR_getsockname, __NR_getpeername, __NR_accept, __NR_accept4,
  __NR_getrlimit, __NR_setrlimit, __NR_prlimit64, __NR_setpriority, __NR_ioprio_set,
  __NR_sched_setscheduler, __NR_sched_setparam, __NR_sched_setattr,
  __NR_getdents64, __NR_seccomp,
  // netd's and bpfloader's maps (bpf.c)
  __NR_bpf,
  // the VM's pid 1, init (pid1 below)
  __NR_getpid, __NR_gettid, __NR_getppid, __NR_kill, __NR_tgkill, __NR_tkill,
  __NR_rt_sigqueueinfo, __NR_rt_tgsigqueueinfo,
#ifdef __NR_pidfd_open
  __NR_pidfd_open,
#endif
  // the VM's kernel (uname_call)
  __NR_uname,
#ifdef __x86_64__
  __NR_open, __NR_creat, __NR_stat, __NR_lstat, __NR_access, __NR_readlink,
  __NR_mkdir, __NR_rmdir, __NR_unlink, __NR_rename, __NR_link, __NR_symlink,
  __NR_chmod, __NR_chown, __NR_lchown, __NR_utime, __NR_utimes, __NR_futimesat,
  __NR_mknod, __NR_uselib, __NR_vfork,
#endif
};
// Also trapped, by rules of their own: clone() with CLONE_VFORK or a new
// namespace, prctl's capability options, getsockopt's SO_PEERCRED and
// SO_PEERSEC, socket(PF_KEY) and socket(AF_NETLINK), sendto() with an
// address, and timerfd_create and timer_create on the alarm clocks.
#define NTRAPPED ((int)(sizeof trapped / sizeof trapped[0]))

// Paths that stay on the host: the kernel's views, which the guest shares,
// except /sys/fs/selinux: the guest's, a view tools/mkguest.py writes into the
// guest tree (SELinux present, permissive, allowing everything; the host's
// policy is not the guest's), completed by selinuxfs_open() and the statfs
// magic below.
static const char *const host_prefixes[] = {"/proc", "/sys"};
// /dev is the guest's (the tree's dev/, emptied at boot like the tmpfs it is
// on a device): Android userspace fills it, init with the property area
// (/dev/__properties__) and its services' sockets (/dev/socket), and the
// guest must never read the host's properties or reach the host's services.
// Binder is emulated (binder_dev). The device nodes that are the same inside
// a VM stay the host's:
static const char *const host_dev[] = {
  "/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty",
  "/dev/ptmx", "/dev/pts", "/dev/fd", "/dev/stdin", "/dev/stdout", "/dev/stderr",
  "/dev/ashmem",
};
// Kernel files whose contents belong to the VM (its kernel would have its
// own), in the tree's .mos/: the kernel log init and its services write
// (/dev/kmsg; a file the writers append to), and the boot configuration
// init reads: command line, bootconfig, device tree (mkguest writes the
// command line). The host's would give away the real device.
static const struct { const char *path, *vm; } vm_files[] = {
  {"/dev/kmsg", "/.mos/kmsg"},
  {"/proc/cmdline", "/.mos/proc/cmdline"},
  {"/proc/bootconfig", "/.mos/proc/bootconfig"},
  {"/proc/device-tree", "/.mos/proc/device-tree"},
  {"/sys/firmware/devicetree/base", "/.mos/proc/device-tree"},
};
// The VM's kernel identity (mkguest --kernel): the image's own kernel, which
// the framework checks against its compatibility matrix, not the host's; the
// host's where the tree has none. uname answers the same (uname_call).
static const struct { const char *path, *vm; } vm_kernel_files[] = {
  {"/proc/version", "/.mos/proc/version"},
  {"/proc/config.gz", "/.mos/proc/config.gz"},
  {"/proc/sys/kernel/osrelease", "/.mos/proc/sys/kernel/osrelease"},
  {"/proc/sys/kernel/version", "/.mos/proc/sys/kernel/version"},
};
// The binder devices, opened through the binder emulation (binder.c). Other
// calls on these paths (stat, access) see /dev/null, a character device.
static const struct { const char *path; int ctx; } binder_dev[] = {
  {"/dev/binder", MB_CTX_BINDER}, {"/dev/hwbinder", MB_CTX_HWBINDER},
  {"/dev/vndbinder", MB_CTX_VNDBINDER}, {"/dev/binderfs/binder", MB_CTX_BINDER},
  {"/dev/binderfs/hwbinder", MB_CTX_HWBINDER}, {"/dev/binderfs/vndbinder", MB_CTX_VNDBINDER},
};
// The goldfish pipe: the Android emulator HALs' channel to the emulator
// (docs/M3.md), opened as a connection to the VM's pipe server (pipesrv.c).
// Other calls on these paths see /dev/null too. (init links qemu_pipe to
// goldfish_pipe; the link's target is a host path, so both names are here.)
static const char *const pipe_dev[] = {"/dev/goldfish_pipe", "/dev/qemu_pipe"};
// The modem's port (rt.h): opened as a pipe connection to the server's
// modem; other calls on it see /dev/null.
// What a process's SELinux context (/proc/<pid>/attr/current) reads as. Not
// the host's (that would give away the app sandbox), and some guest code
// aborts if it reads nothing (servicemanager's getcon).
static const char guest_secontext[] = MB_SECCTX;
#define SELINUXFS "/sys/fs/selinux"
// The VM's bpffs, where bpfloader pins the maps and programs (bpf.c).
#define BPFFS "/sys/fs/bpf"
// The guest's own parts of /sys (files tools/mkguest.py writes): its
// selinuxfs; its bpffs (bpf.c); its cgroup v2 root (init sets the hierarchy
// up there, as cgroups.json says, and records it for libprocessgroup in
// /dev/cgroup_info; netd attaches its programs to it); the in-kernel low
// memory killer's parameters (with those
// writable, lmkd takes its in-kernel path: it records the framework's
// targets, as the memory pressure events it would otherwise need, PSI or
// memcg, are closed to apps); an empty tracefs (docs/M2b.md); its network
// interfaces and FUSE connections, which rt_vm_boot makes (owner.c,
// docs/M4.md).
static const char *const guest_sys[] = {SELINUXFS, "/sys/module/lowmemorykiller", "/sys/kernel/tracing", BPFFS,
                                       "/sys/fs/cgroup", "/sys/class/net", "/sys/fs/fuse/connections"};
#define SELINUX_MAGIC 0xf97cff8cUL
#define BPF_FS_MAGIC_ 0xcafe4a11UL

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

// ---- the VM's pid 1 ----------------------------------------------------------
// init is the VM's pid 1 (docs/M4.md, "init as the VM's pid 1"): libprocessgroup
// sets the cgroups up only in pid 1, and init's children see parent 1. Only
// that one number is virtual: the VM's state records init's real pid at boot
// (owner.c), which shows to the guest as 1, and 1 names it in the calls that
// name a process; every other process keeps its real pid.
RT_NOSSP long rt_host_pid(long pid) {
  long init;
  return pid == 1 && (init = rt_vm_init_pid()) ? init : pid;
}
RT_NOSSP long rt_guest_pid(long pid) {
  long init = rt_vm_init_pid();
  return init && pid == init ? 1 : pid;
}

RT_NOSSP static int seq(const char *a, const char *b);
// "/proc/self/<f>", "/proc/thread-self/<f>" or "/proc/<our pid>/<f>", for a
// file f that is the same for every thread of the process.
RT_NOSSP static int is_proc_self(const char *p, const char *f) {
  if (!mequal(p, "/proc/", 6)) return 0;
  p += 6;
  if (mequal(p, "self/", 5)) return seq(p + 5, f);
  if (mequal(p, "thread-self/", 12)) return seq(p + 12, f);
  long pid = 0;
  if (*p < '0' || *p > '9') return 0;
  while (*p >= '0' && *p <= '9') pid = pid * 10 + (*p++ - '0');
  return *p == '/' && seq(p + 1, f) && rt_host_pid(pid) == rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
}
RT_NOSSP static int is_proc_exe(const char *p) { return is_proc_self(p, "exe"); }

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

RT_NOSSP static int is_pipe_dev(const char *p) {
  if (!p || p[0] != '/' || rt_root_fd < 0) return 0;
  p = strip_lead(p);
  for (size_t i = 0; i < sizeof pipe_dev / sizeof *pipe_dev; i++)
    if (seq(p, pipe_dev[i])) return 1;
  return 0;
}

RT_NOSSP static int is_modem_dev(const char *p) {
  return p && p[0] == '/' && rt_root_fd >= 0 && seq(strip_lead(p), RT_MODEM_DEV);
}

// The goldfish address space device (asdev.c), in a VM.
RT_NOSSP static int is_as_dev(const char *p) {
  if (!p || p[0] != '/' || rt_root_fd < 0) return 0;
  return seq(strip_lead(p), "/dev/goldfish_address_space");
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
RT_NOSSP static int in_bpffs(const char *p) {
  return p && p[0] == '/' && has_prefix(strip_lead(p), BPFFS);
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
// /proc/1<rest>: init's /proc, under its real pid.
RT_NOSSP static const char *proc_init(const char *rest, char *buf, size_t cap) {
  char d[24];
  int k = 0;
  unsigned long v = (unsigned long)rt_vm_init_pid();
  do d[k++] = (char)('0' + v % 10); while ((v /= 10) && k < (int)sizeof d);
  size_t n = slen(rest);
  if (6 + (size_t)k + n + 1 > cap) return NULL;
  mcopy(buf, "/proc/", 6);
  size_t o = 6;
  while (k) buf[o++] = d[--k];
  mcopy(buf + o, rest, n + 1);
  return buf;
}

// A mount namespace of the process's own (zygote's and its children's):
// mounts made after unshare(CLONE_NEWNS) and once / is made slave or private
// (zygote's mount("rootfs", "/", MS_SLAVE | MS_REC)) are this process's, and
// its children's: kept here, in the runtime's memory, which a fork copies and
// an exec keeps, as the kernel's namespace is. Before that, a process's
// mounts are the VM's (owner.c), as init's are on its shared /. A mount here
// hides the VM's on the same path and under it, as one mounted over them
// does; the VM's mounts made later are still seen elsewhere, as through a
// slave. A tmpfs is an empty directory of the VM's own (/.mos/ns, emptied
// at boot) bound on the target: zygote isolates an app's data so (tmpfs on
// /data/data, /data/user and /data/user_de, then /data/user/0 made in it),
// and stops if it can't (webview_zygote). VirtualApp keeps its path
// redirections per process the same way (IOUniformer: the list in the
// process's memory, inherited on fork), set by its framework rather than
// by the guest's own mounts.
#define NS_N 16
static int ns_state;  // 0: the VM's mounts; 1: unshared; 2: its own
static struct {
  int used;
  char target[RT_BIND_PATH], source[RT_BIND_PATH];  // clean guest paths
} ns_mnt[NS_N];
// As rt_vm_bound, in the process's own mounts.
RT_NOSSP static size_t ns_bound(const char *p, char *src, size_t cap) {
  size_t best = 0;
  if (ns_state != 2) return 0;
  for (int i = 0; i < NS_N; i++) {
    if (!__atomic_load_n(&ns_mnt[i].used, __ATOMIC_ACQUIRE)) continue;
    const char *t = ns_mnt[i].target;
    size_t k = 0;
    while (t[k] && t[k] == p[k]) k++;
    if (t[k] || (p[k] && p[k] != '/') || k <= best) continue;
    size_t n = slen(ns_mnt[i].source);
    if (n >= cap) continue;
    mcopy(src, ns_mnt[i].source, n + 1);
    best = k;
  }
  return best;
}
RT_NOSSP static long ns_bind(const char *source, const char *target) {
  int e = -1;
  for (int i = 0; i < NS_N; i++) {  // a mount on the same target replaces it
    int used = __atomic_load_n(&ns_mnt[i].used, __ATOMIC_ACQUIRE);
    if (used ? seq(ns_mnt[i].target, target) : e < 0) e = i;
  }
  if (e < 0) return -ENOSPC;
  __atomic_store_n(&ns_mnt[e].used, 0, __ATOMIC_RELEASE);
  mcopy(ns_mnt[e].target, target, slen(target) + 1);
  mcopy(ns_mnt[e].source, source, slen(source) + 1);
  __atomic_store_n(&ns_mnt[e].used, 1, __ATOMIC_RELEASE);
  return 0;
}
RT_NOSSP static long ns_unbind(const char *target) {
  long r = -EINVAL;
  for (int i = 0; i < NS_N; i++)
    if (__atomic_load_n(&ns_mnt[i].used, __ATOMIC_ACQUIRE) && seq(ns_mnt[i].target, target)) {
      __atomic_store_n(&ns_mnt[i].used, 0, __ATOMIC_RELEASE);
      r = 0;
    }
  return r;
}

// The VM's bind mounts (owner.c), on a path in the tree, in place: the part
// of s in a mount's target becomes its source, again while that lands in
// another one (init binds /data/data on /data/user/0, then /data/user on
// /data_mirror/data_ce/null). This is PRoot's model, prefix substitution,
// with the table filled by the guest's own mount calls (mount_call). It
// applies to the absolute paths the guest names, not to a relative path from
// outside a target, nor where the kernel's walk goes through a symlink or
// "..". A mount whose source and target nest (init's /linkerconfig/bootstrap
// on /linkerconfig) is applied once and ends the walk: its source is the
// directory under the mount, which the mount itself no longer covers.
// 0, or -1 if it would not fit in cap.
#define BIND_HOPS 8
RT_NOSSP static int bind_path(char *s, size_t cap) {
  char src[RT_BIND_PATH];
  for (int hop = 0; hop < BIND_HOPS; hop++) {
    size_t t = ns_bound(s, src, sizeof src);  // the process's own first: they hide the VM's
    if (!t) t = rt_vm_bound(s, src, sizeof src);
    if (!t) return 0;
    size_t k = slen(src), n = slen(s);
    int nested = k > t ? mequal(src, s, t) && src[t] == '/' : k < t && mequal(src, s, k) && s[k] == '/';
    if (k + (n - t) + 1 > cap) return -1;
    if (k < t) mmove_down(s + k, s + t, n - t + 1);
    else for (size_t i = n - t + 1; i--;) s[k + i] = s[t + i];
    mcopy(s, src, k);
    if (nested) return 0;
  }
  return 0;
}

// The read-only partitions of the image. With a shared tree (mos-run -s),
// several VMs use one copy of them, and each VM's root holds the rest: its
// data, /dev, /.mos and the like (docs/M5.md).
static const char *const sys_parts[] = {
  "/system", "/system_ext", "/product", "/vendor", "/vendor_dlkm", "/odm", "/odm_dlkm", "/apex",
};
RT_NOSSP int rt_is_sys_path(const char *p) {
  for (size_t i = 0; i < sizeof sys_parts / sizeof *sys_parts; i++)
    if (has_prefix(p, sys_parts[i])) return 1;
  return 0;
}

RT_NOSSP static const char *map_path(const char *p, char *buf, size_t cap, int virt) {
  if (!p || p[0] != '/') return p;
  p = strip_lead(p);
  if (virt && is_proc_exe(p)) return G.exe_host;
  if (virt && (binder_ctx(p) >= 0 || is_pipe_dev(p) || is_modem_dev(p) || is_as_dev(p))) return "/dev/null";
  const char *pre = "", *rest = p;
  for (size_t i = 0; i < sizeof vm_files / sizeof *vm_files; i++)
    if (has_prefix(p, vm_files[i].path)) {
      pre = vm_files[i].vm;
      rest = p + slen(vm_files[i].path);
      goto guest;
    }
  for (size_t i = 0; i < sizeof vm_kernel_files / sizeof *vm_kernel_files; i++) {
    if (!seq(p, vm_kernel_files[i].path)) continue;
    size_t a = slen(vm_kernel_files[i].vm);
    if (G.root_len + a + 1 > cap) return NULL;
    mcopy(buf, G.root, G.root_len);
    mcopy(buf + G.root_len, vm_kernel_files[i].vm, a + 1);
    return rt_syscall(__NR_faccessat, AT_FDCWD, (long)buf, F_OK, 0, 0, 0) == 0 ? buf : p;
  }
  if (has_prefix(p, "/dev")) {
    for (size_t i = 0; i < sizeof host_dev / sizeof *host_dev; i++)
      if (has_prefix(p, host_dev[i])) return p;
    goto guest;
  }
  for (size_t i = 0; i < sizeof guest_sys / sizeof *guest_sys; i++)
    if (has_prefix(p, guest_sys[i])) goto guest;
  if (has_prefix(p, "/proc/1") && rt_vm_init_pid()) return proc_init(p + 7, buf, cap);
  for (size_t i = 0; i < sizeof host_prefixes / sizeof *host_prefixes; i++)
    if (has_prefix(p, host_prefixes[i])) return p;
guest:;
  size_t a = slen(pre), n = slen(rest);
  if (G.root_len + a + n + 1 > cap) return NULL;
  mcopy(buf, G.root, G.root_len);
  mcopy(buf + G.root_len, pre, a);
  mcopy(buf + G.root_len + a, rest, n + 1);
  if (!a && bind_path(buf + G.root_len, cap - G.root_len)) return NULL;
  if (!a && G.sys_len && rt_is_sys_path(buf + G.root_len)) {  // from the shared tree
    size_t g = slen(buf + G.root_len);
    if (G.sys_len + g + 1 > cap) return NULL;
    if (G.sys_len < G.root_len) mmove_down(buf + G.sys_len, buf + G.root_len, g + 1);
    else for (size_t i = g + 1; i--;) buf[G.sys_len + i] = buf[G.root_len + i];
    mcopy(buf, G.sys, G.sys_len);
  }
  return buf;
}

RT_NOSSP static int is_kmsg(const char *p) { return p && p[0] == '/' && seq(strip_lead(p), "/dev/kmsg"); }

const char *rt_map_path(const char *p, char *buf, size_t cap) { return map_path(p, buf, cap, 1); }

// Host path -> guest path, in place, for results the kernel hands back
// (readlink targets, getcwd). Paths outside the guest root are left as is.
RT_NOSSP long rt_unmap_path(char *s, long len) {
  long r = (long)G.sys_len;
  if (!r || len < r || !mequal(s, G.sys, (size_t)r) || (len > r && s[r] != '/')) r = (long)G.root_len;
  if (len < r || !mequal(s, r == (long)G.root_len ? G.root : G.sys, (size_t)r) || (len > r && s[r] != '/'))
    return len;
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

#define SYSCALL6(nr, a) rt_syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5])

// /proc/sys: the VM's kernel tunables. init and its rc files set dozens (some
// fatally: init reads kptr_restrict back after writing it), which an app may
// not. A tunable the host lets someone write is the VM's own from its first
// open on: a file in the tree's .mos/sysctl/ (named as sysctl(8) names it,
// kernel.kptr_restrict), starting with the host's value, which every later
// open, read or write, gets. Boot empties it. Read-only ones and directories
// stay the host's. Returns -ENOSYS to leave the open to the host.
RT_NOSSP static long sysctl_open(const char *path, long flags, long mode, char *b) {
  if (!path || path[0] != '/') return -ENOSYS;
  const char *p = strip_lead(path);
  if (!mequal(p, "/proc/sys/", 10) || !p[10] || (flags & O_DIRECTORY)) return -ENOSYS;
  for (size_t i = 0; i < sizeof vm_kernel_files / sizeof *vm_kernel_files; i++)
    if (seq(p, vm_kernel_files[i].path)) return -ENOSYS;  // the VM's kernel: map_path
  const char *rest = p + 10;
  static const char dir[] = "/.mos/sysctl";
  size_t n = slen(rest);
  if (G.root_len + sizeof dir + 1 + n + 1 > BUFSZ) return -ENAMETOOLONG;
  mcopy(b, G.root, G.root_len);
  mcopy(b + G.root_len, dir, sizeof dir);  // with the NUL
  char *name = b + G.root_len + sizeof dir;
  name[-1] = '/';
  for (size_t i = 0; i <= n; i++) name[i] = rest[i] == '/' ? '.' : rest[i];
  long wr = (flags & O_ACCMODE) != O_RDONLY;
  long oflags = flags | (wr && !(flags & O_APPEND) ? O_TRUNC : 0);
  long fd = rt_syscall(__NR_openat, AT_FDCWD, (long)b, oflags & ~O_CREAT, 0, 0, 0);
  if (fd != -ENOENT) return fd;
  struct stat st;
  long r = rt_syscall(__NR_newfstatat, AT_FDCWD, (long)p, (long)&st, 0, 0, 0);
  if (r == -ENOENT || r == -ENOTDIR) return r;
  if (r == 0 && (!S_ISREG(st.st_mode) || !(st.st_mode & 0222))) return -ENOSYS;
  name[-1] = 0;
  rt_syscall(__NR_mkdirat, AT_FDCWD, (long)b, 0700, 0, 0, 0);
  name[-1] = '/';
  long tfd = rt_syscall(__NR_openat, AT_FDCWD, (long)b, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644, 0, 0);
  if (tfd >= 0) {
    long hfd = rt_syscall(__NR_openat, AT_FDCWD, (long)p, O_RDONLY | O_CLOEXEC, 0, 0, 0);
    if (hfd >= 0) {
      char v[512];
      long k = rt_syscall(__NR_read, hfd, (long)v, sizeof v, 0, 0, 0);
      if (k > 0) rt_syscall(__NR_write, tfd, (long)v, k, 0, 0, 0);
      rt_syscall(__NR_close, hfd, 0, 0, 0, 0, 0);
    }
    rt_syscall(__NR_close, tfd, 0, 0, 0, 0, 0);
  }
  return rt_syscall(__NR_openat, AT_FDCWD, (long)b, oflags & ~O_CREAT, mode, 0, 0);
}

// /proc/self/stat with field 28, startstack, the guest's: bionic finds the
// main thread's stack by looking that address up in /proc/self/maps (and
// takes RLIMIT_STACK as its size), and ART protects the stack's lowest page.
// The kernel's value is the host's stack, which the guest never runs on.
// And the VM's pid 1: in init, pid 1 and parent 0; where the parent is init,
// parent 1. Other fields are the kernel's. -ENOSYS: not this file.
RT_NOSSP static long self_stat_open(const char *path, long flags) {
  if (!rt_stack_start || !path || path[0] != '/' || (flags & O_ACCMODE) != O_RDONLY) return -ENOSYS;
  path = strip_lead(path);
  if (!is_proc_self(path, "stat")) return -ENOSYS;
  char in[1024], out[1100];
  // "/proc/<pid>/stat" names us (/proc/1 in init): the kernel's file is ours.
  const char *hp = path[6] >= '0' && path[6] <= '9' ? "/proc/self/stat" : path;
  long hfd = rt_syscall(__NR_openat, AT_FDCWD, (long)hp, O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (hfd < 0) return hfd;
  long n = rt_syscall(__NR_read, hfd, (long)in, sizeof in - 1, 0, 0, 0);
  rt_syscall(__NR_close, hfd, 0, 0, 0, 0, 0);
  if (n <= 0) return n < 0 ? n : -EIO;
  in[n] = 0;
  long i = n, o = 0;
  while (i > 0 && in[i - 1] != ')') i--;  // comm may hold ')' and blanks: the last one ends it
  if (!i) return -EIO;
  long init = rt_vm_init_pid(), me = rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
  long c = 0;
  if (init && me == init) {  // "<pid> (comm)": pid 1
    out[o++] = '1';
    while (c < i && in[c] != ' ') c++;
  }
  mcopy(out + o, in + c, (size_t)(i - c));
  o += i - c;
  // Fields after comm: " S ppid ...", startstack is the 26th of them.
  for (int field = 2; i < n; ) {
    if (in[i] == ' ') {
      out[o++] = in[i++];
      field++;
      if (field == 4 || field == 28) {
        unsigned long v = 0;
        if (field == 28) {
          v = rt_stack_start;
        } else {
          for (long j = i; j < n && in[j] >= '0' && in[j] <= '9'; j++) v = v * 10 + (unsigned long)(in[j] - '0');
          v = init && me == init ? 0 : (unsigned long)rt_guest_pid((long)v);
        }
        char d[24];
        int k = 0;
        do d[k++] = (char)('0' + v % 10); while ((v /= 10) && k < (int)sizeof d);
        while (k) out[o++] = d[--k];
        while (i < n && in[i] != ' ') i++;
      }
      continue;
    }
    out[o++] = in[i++];
  }
  long cloexec = (flags & O_CLOEXEC) ? 1 /* MFD_CLOEXEC */ : 0;
  long fd = rt_syscall(__NR_memfd_create, (long)"stat", cloexec, 0, 0, 0, 0);
  if (fd < 0) return fd;
  rt_syscall(__NR_write, fd, (long)out, o, 0, 0, 0);
  rt_syscall(__NR_lseek, fd, 0, SEEK_SET, 0, 0, 0);
  return fd;
}

#define MAX_STATUS_GROUPS 64  // cred.c's MAX_GROUPS
// /proc/<pid>/status (also self, thread-self and <pid>/task/<tid>): the
// guest's credentials, not the host app's. ActivityManager takes a content
// provider's process for dead unless that file's Uid is the process's uid
// (ContentProviderHelper.isProcessAliveLocked, through Process.getUidForPid),
// and then no app gets the settings provider of system_server. In our own
// process: the ids, groups and capabilities of cred.c. In another: its euid
// and egid as the VM publishes them (owner.c, as for SO_PEERCRED) for all four
// ids, no groups, and the kernel's capabilities. Pid, Tgid, PPid and the NS
// lines: the VM's pid 1. Other lines are the kernel's. -ENOSYS: not this file.
RT_NOSSP static int put_dec(char *o, unsigned long v) {
  char d[24];
  int k = 0, n = 0;
  do d[k++] = (char)('0' + v % 10); while ((v /= 10) && k < (int)sizeof d);
  while (k) o[n++] = d[--k];
  return n;
}
RT_NOSSP static int put_hex(char *o, unsigned long v) {
  char d[16];
  int k = 0, n = 0;
  do d[k++] = "0123456789abcdef"[v & 15]; while ((v >>= 4) && k < (int)sizeof d);
  o[n++] = '0';
  o[n++] = 'x';
  while (k) o[n++] = d[--k];
  return n;
}
RT_NOSSP static int put_str(char *o, const char *s) {
  size_t n = slen(s);
  mcopy(o, s, n);
  return (int)n;
}
RT_NOSSP static int line_is(const char *l, long len, const char *key) {
  long k = (long)slen(key);  // "<key>:\t"
  return len > k + 1 && mequal(l, key, (size_t)k) && l[k] == ':' && l[k + 1] == '\t';
}
RT_NOSSP static long status_open(const char *path, long flags, char *b) {
  if (!path || path[0] != '/' || (flags & O_ACCMODE) != O_RDONLY) return -ENOSYS;
  path = strip_lead(path);
  if (!mequal(path, "/proc/", 6)) return -ENOSYS;
  const char *p = path + 6, *hp = path;
  long me = rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0), pid = 0, tid = 0;
  if (mequal(p, "self/", 5)) {
    pid = me, p += 5;
  } else if (mequal(p, "thread-self/", 12)) {
    pid = me, p += 12;
  } else {
    if (*p < '0' || *p > '9') return -ENOSYS;
    while (*p >= '0' && *p <= '9' && pid < 1L << 30) pid = pid * 10 + (*p++ - '0');
    if (*p++ != '/') return -ENOSYS;
    pid = rt_host_pid(pid);
    hp = 0;
  }
  if (mequal(p, "task/", 5)) {
    p += 5;
    if (*p < '0' || *p > '9') return -ENOSYS;
    while (*p >= '0' && *p <= '9' && tid < 1L << 30) tid = tid * 10 + (*p++ - '0');
    if (*p++ != '/') return -ENOSYS;
    tid = rt_host_pid(tid);
    hp = 0;
  }
  if (!seq(p, "status")) return -ENOSYS;
  if (!hp) {  // the host's name: /proc/<pid>[/task/<tid>]/status
    long o = 6;
    mcopy(b, "/proc/", 6);
    o += put_dec(b + o, (unsigned long)pid);
    if (tid) {
      mcopy(b + o, "/task/", 6);
      o += 6;
      o += put_dec(b + o, (unsigned long)tid);
    }
    mcopy(b + o, "/status", 8);
    hp = b;
  }
  char in[2560], out[3584];
  long hfd = rt_syscall(__NR_openat, AT_FDCWD, (long)hp, O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (hfd < 0) return hfd;
  long n = rt_syscall(__NR_read, hfd, (long)in, sizeof in, 0, 0, 0);
  rt_syscall(__NR_close, hfd, 0, 0, 0, 0, 0);
  if (n < 0) return n;
  int self = pid == me, u[4], g[4], ng = 0;
  const unsigned *grp = 0;
  uint64_t cap[5] = {0};
  if (self) {
    rt_cred_status(u, g, &grp, &ng, cap);
  } else {
    unsigned eu, eg;
    rt_vm_peer_cred(pid, &eu, &eg);
    for (int k = 0; k < 4; k++) u[k] = (int)eu, g[k] = (int)eg;
  }
  long init = rt_vm_init_pid(), o = 0;
  static const char *const caps[5] = {"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"};
  static const char *const pids[] = {"Pid", "Tgid", "PPid", "NStgid", "NSpid", "NSpgid", "NSsid"};
  for (long i = 0; i < n;) {
    long e = i;
    while (e < n && in[e] != '\n') e++;
    const char *l = in + i;
    long len = e - i;
    if (o + len + 16 * 12 + MAX_STATUS_GROUPS * 12 > (long)sizeof out) break;
    int done = 0;
    if (line_is(l, len, "Uid") || line_is(l, len, "Gid")) {
      const int *v = l[0] == 'U' ? u : g;
      mcopy(out + o, l, 4);
      o += 4;
      for (int k = 0; k < 4; k++) {
        out[o++] = '\t';
        o += put_dec(out + o, (unsigned)v[k]);
      }
      done = 1;
    } else if (line_is(l, len, "Groups")) {
      mcopy(out + o, "Groups:\t", 8);
      o += 8;
      for (int k = 0; k < ng && k < MAX_STATUS_GROUPS; k++) {
        if (k) out[o++] = ' ';
        o += put_dec(out + o, grp[k]);
      }
      out[o++] = ' ';
      done = 1;
    }
    for (int c = 0; self && !done && c < 5; c++) {
      if (!line_is(l, len, caps[c])) continue;
      mcopy(out + o, l, 8);  // "CapXxx:\t"
      o += 8;
      for (int k = 0; k < 16; k++) out[o++] = "0123456789abcdef"[(cap[c] >> (60 - 4 * k)) & 15];
      done = 1;
    }
    for (size_t c = 0; init && !done && c < sizeof pids / sizeof *pids; c++) {
      long k = (long)slen(pids[c]);
      if (!line_is(l, len, pids[c])) continue;
      mcopy(out + o, l, (size_t)k + 1);
      o += k + 1;
      for (long j = k + 1; j < len;) {  // each number, the first and any nested ones
        if (l[j] < '0' || l[j] > '9') {
          out[o++] = l[j++];
          continue;
        }
        unsigned long v = 0;
        while (j < len && l[j] >= '0' && l[j] <= '9') v = v * 10 + (unsigned long)(l[j++] - '0');
        v = c == 2 && pid == init ? 0 : (unsigned long)rt_guest_pid((long)v);  // init's parent: 0
        o += put_dec(out + o, v);
      }
      done = 1;
    }
    if (!done) {
      mcopy(out + o, l, (size_t)len);
      o += len;
    }
    if (e < n) out[o++] = '\n';
    i = e + 1;
  }
  long fd = rt_syscall(__NR_memfd_create, (long)"status", (flags & O_CLOEXEC) ? 1 : 0, 0, 0, 0, 0);
  if (fd < 0) return fd;
  rt_syscall(__NR_write, fd, (long)out, o, 0, 0, 0);
  rt_syscall(__NR_lseek, fd, 0, SEEK_SET, 0, 0, 0);
  return fd;
}

// The runtime's fds are not the guest's: listings of /proc/<pid>/fd leave
// them out. (zygote checks every fd it finds there before it forks, and
// refuses a directory such as our root.) A cheap scan of the entries first:
// the directory is looked at only if a name is a number in the range.
#define DIRENT_RECLEN 16  // struct linux_dirent64: ino, off, reclen, type, name
#define DIRENT_NAME 19
RT_NOSSP static int rt_fd_name(const char *n) {
  long v = 0;
  if (*n < '0' || *n > '9') return 0;
  while (*n >= '0' && *n <= '9' && v < 1L << 30) v = v * 10 + (*n++ - '0');
  return !*n && v >= rt_fd_base && v < rt_fd_base + RT_FD_SPAN;
}
RT_NOSSP static int is_proc_fd_dir(long fd, char *b) {
  char p[40] = "/proc/self/fd/", d[16];
  int k = 0, i = 14;
  unsigned long v = (unsigned long)fd;
  do d[k++] = (char)('0' + v % 10); while ((v /= 10) && k < (int)sizeof d);
  while (k) p[i++] = d[--k];
  p[i] = 0;
  long n = rt_syscall(__NR_readlinkat, AT_FDCWD, (long)p, (long)b, BUFSZ - 1, 0, 0);
  if (n <= 0) return 0;
  b[n] = 0;
  const char *q = b;
  if (!mequal(q, "/proc/", 6)) return 0;
  q += 6;
  for (int part = 0; part < 2; part++) {  // <pid>/ then maybe task/<tid>/
    if (*q < '0' || *q > '9') return 0;
    while (*q >= '0' && *q <= '9') q++;
    if (seq(q, "/fd")) return 1;
    if (part || !mequal(q, "/task/", 6)) return 0;
    q += 6;
  }
  return 0;
}
// With a shared tree, the VM's root links the partitions' names to it (the
// kernel follows those links for a relative path from /, or /bin and /etc);
// a listing of / shows them as the directories they are on a device.
RT_NOSSP static int is_sys_link(const char *d) {
  if ((unsigned char)d[DIRENT_RECLEN + 2] != DT_LNK) return 0;
  for (size_t i = 0; i < sizeof sys_parts / sizeof *sys_parts; i++)
    if (seq(d + DIRENT_NAME, sys_parts[i] + 1)) return 1;
  return 0;
}
RT_NOSSP static int is_root_fd(long fd, char *b) {
  char p[40];
  p[put_str(p, "/proc/self/fd/") + put_dec(p + 14, (unsigned long)(unsigned int)fd)] = 0;
  long n = rt_syscall(__NR_readlinkat, AT_FDCWD, (long)p, (long)b, BUFSZ - 1, 0, 0);
  return n == (long)G.root_len && mequal(b, G.root, G.root_len);
}
RT_NOSSP static long getdents_call(long a[6], char *b) {
  for (;;) {
    long n = SYSCALL6(__NR_getdents64, a), off, o = 0, hit = 0, lnk = 0;
    if (n <= 0) return n;
    char *d = (char *)a[1];
    unsigned short len;
    for (off = 0; off < n; off += len) {
      mcopy(&len, d + off + DIRENT_RECLEN, sizeof len);
      if (!len) return n;
      hit |= rt_fd_name(d + off + DIRENT_NAME);
      lnk |= G.sys_len && is_sys_link(d + off);
    }
    if (lnk && is_root_fd(a[0], b))
      for (off = 0; off < n; off += len) {
        mcopy(&len, d + off + DIRENT_RECLEN, sizeof len);
        if (is_sys_link(d + off)) d[off + DIRENT_RECLEN + 2] = (char)DT_DIR;
      }
    if (!hit || !is_proc_fd_dir(a[0], b)) return n;
    for (off = 0; off < n; off += len) {
      mcopy(&len, d + off + DIRENT_RECLEN, sizeof len);
      if (rt_fd_name(d + off + DIRENT_NAME)) continue;
      if (o != off) mmove_down(d + o, d + off, len);
      o += len;
    }
    if (o) return o;  // all of them ours: read on
  }
}

// ---- the VM's cgroups -----------------------------------------------------------
// init mounts the hierarchies cgroups.json lists (mount changes nothing here:
// they are directories of the guest tree, so their files are plain files),
// and libprocessgroup puts each service and app in a cgroup of its own by
// writing its pid to the cgroup's cgroup.procs, a plain file that keeps the
// last pid written. To stop a service or an app it reads the members back
// and kills them until none is left, then removes the cgroup. So a read
// lists only the members still alive (not zombies) that were already alive
// when the file was last written (a pid the kernel has since given to a new
// process isn't the member's), and removing a cgroup removes its files, as
// cgroupfs does, unless a member is alive or it has cgroups below it.
static const char *const cgroup_roots[] = {
  "/sys/fs/cgroup", "/dev/blkio", "/dev/cpuctl", "/dev/cpuset", "/dev/memcg", "/dev/stune", "/acct",
};
// Guest path (absolute) in one of the VM's cgroup hierarchies.
RT_NOSSP static int in_cgroups(const char *p) {
  if (!p || p[0] != '/') return 0;
  p = strip_lead(p);
  for (size_t i = 0; i < sizeof cgroup_roots / sizeof *cgroup_roots; i++)
    if (has_prefix(p, cgroup_roots[i])) return 1;
  return 0;
}
RT_NOSSP static int is_members_name(const char *name) { return seq(name, "cgroup.procs") || seq(name, "tasks"); }
RT_NOSSP static int is_members_file(const char *p) {
  if (!in_cgroups(p)) return 0;
  const char *base = p;
  for (const char *c = p; *c; c++)
    if (*c == '/') base = c + 1;
  return is_members_name(base);
}

// The members a cgroup.procs (or tasks) file lists that are still theirs:
// "pid\n" each into out (cap bytes), from (dirfd, path) (host). Returns the
// count, or -errno.
RT_NOSSP static long live_members(long dirfd, const char *path, char *out, long cap, long *outlen) {
  char in[4096];
  long fd = rt_syscall(__NR_openat, dirfd, (long)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return fd;
  struct stat st;
  long r = rt_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0);
  long n = r ? r : rt_syscall(__NR_read, fd, (long)in, sizeof in - 1, 0, 0, 0);
  rt_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
  if (n < 0) return n;
  // The file's last write, in clock ticks since boot (USER_HZ, 100 a second),
  // as /proc/<pid>/stat gives start times; one tick to spare.
  struct timespec real, boot;
  rt_syscall(__NR_clock_gettime, CLOCK_REALTIME, (long)&real, 0, 0, 0, 0);
  rt_syscall(__NR_clock_gettime, CLOCK_BOOTTIME, (long)&boot, 0, 0, 0, 0);
  long long ns = ((long long)st.st_mtim.tv_sec - real.tv_sec + boot.tv_sec) * 1000000000LL +
                 (st.st_mtim.tv_nsec - real.tv_nsec + boot.tv_nsec);
  uint64_t limit = ns > 0 ? (uint64_t)(ns / 10000000LL) + 1 : 0;
  long count = 0, o = 0;
  for (long i = 0; i < n;) {
    while (i < n && (in[i] < '0' || in[i] > '9')) i++;
    long pid = 0;
    while (i < n && in[i] >= '0' && in[i] <= '9') pid = pid * 10 + (in[i++] - '0');
    char state = 0;
    uint64_t start = 0;
    if (pid <= 0 || rt_proc_stat(pid, &state, 0, &start) || state == 'Z' || state == 'X' || start > limit)
      continue;
    count++;
    char d[24];
    int k = 0;
    long v = pid;
    do d[k++] = (char)('0' + v % 10); while ((v /= 10) && k < (int)sizeof d);
    if (out && o + k + 1 <= cap) {
      while (k) out[o++] = d[--k];
      out[o++] = '\n';
    }
  }
  if (outlen) *outlen = o;
  return count;
}

// open of a members file for reading: its live members, in a memfd.
// -ENOSYS: not one.
RT_NOSSP static long members_open(const char *path, long flags, char *b) {
  if ((flags & O_ACCMODE) != O_RDONLY || !is_members_file(path)) return -ENOSYS;
  const char *m = map_path(path, b, BUFSZ, 1);
  if (!m) return -ENAMETOOLONG;
  char out[4096];
  long len = 0, r = live_members(AT_FDCWD, m, out, sizeof out, &len);
  if (r < 0) return r;
  long fd = rt_syscall(__NR_memfd_create, (long)"cgroup.procs", (flags & O_CLOEXEC) ? 1 : 0, 0, 0, 0, 0);
  if (fd < 0) return fd;
  rt_syscall(__NR_write, fd, (long)out, len, 0, 0, 0);
  rt_syscall(__NR_lseek, fd, 0, SEEK_SET, 0, 0, 0);
  return fd;
}

// rmdir of a cgroup (dirfd, path: host, mapped): first its files, as
// cgroupfs; -EBUSY while a member lives or a cgroup is below it. 0: go on
// with the rmdir.
RT_NOSSP static long cgroup_rmdir(long dirfd, const char *path) {
  long dfd = rt_syscall(__NR_openat, dirfd, (long)path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
  if (dfd < 0) return 0;  // the rmdir says why
  char d[2048];
  long r = 0;
  for (int pass = 0; pass < 2 && !r; pass++) {
    for (int again = 1; again && !r;) {
      again = 0;
      rt_syscall(__NR_lseek, dfd, 0, SEEK_SET, 0, 0, 0);
      for (long n; !r && (n = rt_syscall(__NR_getdents64, dfd, (long)d, sizeof d, 0, 0, 0)) > 0;) {
        unsigned short len;
        for (long off = 0; off < n && !r; off += len) {
          mcopy(&len, d + off + DIRENT_RECLEN, sizeof len);
          if (!len) break;
          const char *name = d + off + DIRENT_NAME;
          unsigned char type = (unsigned char)d[off + DIRENT_RECLEN + 2];
          if (seq(name, ".") || seq(name, "..")) continue;
          if (pass == 0) {  // may it go?
            if (type == DT_DIR) r = -EBUSY;
            else if (is_members_name(name) && live_members(dfd, name, 0, 0, 0) > 0) r = -EBUSY;
            continue;
          }
          uint64_t key[2];
          int k = rt_own_unlinking(dfd, name, key);
          if (rt_syscall(__NR_unlinkat, dfd, (long)name, 0, 0, 0, 0) == 0) {
            if (k) rt_own_unlinked(key);
            again = 1;
          }
        }
      }
      if (pass == 0) break;
    }
  }
  rt_syscall(__NR_close, dfd, 0, 0, 0, 0, 0);
  return r;
}

RT_NOSSP static long pipe_open(long flags, char *b);
RT_NOSSP static long modem_open(long flags, char *b);
RT_NOSSP static int is_input_path(const char *p);
RT_NOSSP static long input_open(const char *m, long flags, char *b);

// The shared tree's partitions are read-only for the VMs on it, as on a
// device, where they are read-only mounts: a call that would change a file
// or directory there fails with EROFS, and a hard link or a rename between
// the shared tree and the VM's own files with EXDEV, as between two mounts.
// (Without this, the guest's root could change the files of every VM.) What
// counts is where the kernel would land, not the name: the VM's root links
// its partitions' names to the shared tree, and /etc, /bin and /init to
// places in them, and a relative path, or a symlink the guest made, can lead
// there too. So unless the name already says it, the entry is opened with
// O_PATH (through a symlink at its end if the call follows one), or its
// directory if it doesn't exist yet, and the kernel's path for it decides.
// A dangling symlink the call would create through counts by its target.
// (The writes init redirects to the VM's own files, the APEX list, aren't
// writes there.)
RT_NOSSP static int in_sys_host(const char *h) {
  return h && mequal(h, G.sys, G.sys_len) && (h[G.sys_len] == '/' || !h[G.sys_len]);
}
RT_NOSSP static int sys_fd(long fd) {
  char p[40], t[RT_ROOT_MAX + 2];
  int n = (int)fd == AT_FDCWD ? put_str(p, "/proc/self/cwd")
                              : put_str(p, "/proc/self/fd/") + put_dec(p + 14, (unsigned long)(unsigned int)fd);
  p[n] = 0;
  long k = rt_syscall(__NR_readlinkat, AT_FDCWD, (long)p, (long)t, sizeof t - 1, 0, 0);
  if (k <= 0) return 0;
  t[k] = 0;
  return in_sys_host(t);
}
RT_NOSSP static int sys_opened(long dirfd, const char *m, long flags) {
  long fd = rt_syscall(__NR_openat, dirfd, (long)m, O_PATH | O_CLOEXEC | flags, 0, 0, 0);
  if (fd < 0) return -1;
  int r = sys_fd(fd);
  rt_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
  return r;
}
RT_NOSSP static int sys_at(long dirfd, long path, char *b, int follow) {
  if (!path) return sys_fd(dirfd);
  const char *m = map_path((const char *)path, b, BUFSZ, 1);
  if (!m || !*m) return 0;  // the call itself says ENAMETOOLONG or ENOENT
  if (m[0] == '/' && in_sys_host(m)) return 1;
  int r = sys_opened(dirfd, m, follow ? 0 : O_NOFOLLOW);
  if (r >= 0) return r;
  if (follow) {  // a dangling symlink?
    char t[RT_ROOT_MAX + 2];
    long k = rt_syscall(__NR_readlinkat, dirfd, (long)m, (long)t, sizeof t - 1, 0, 0);
    if (k > 0 && t[0] == '/') {
      t[k] = 0;
      if (in_sys_host(t)) return 1;
    }
  }
  size_t k = slen(m);
  while (k > 1 && m[k - 1] == '/') k--;
  while (k && m[k - 1] != '/') k--;
  if (!k) return sys_fd(dirfd);
  if (m != b) mcopy(b, m, k);
  b[k] = 0;
  return sys_opened(dirfd, b, O_DIRECTORY) > 0;
}
// Two paths (rename, link): EROFS within the shared tree, EXDEV between it
// and the VM's files.
RT_NOSSP static long sys_two(long d1, long p1, long d2, long p2, int follow1, char *b) {
  int s1 = sys_at(d1, p1, b, follow1), s2 = sys_at(d2, p2, b, 0);
  return s1 && s2 ? -EROFS : s1 || s2 ? -EXDEV : 0;
}
static const char apex_list[] = "/apex/apex-info-list.xml";
RT_NOSSP static int is_apex_list(const char *p) { return p && p[0] == '/' && seq(strip_lead(p), apex_list); }
#define OPEN_WRITES(f) (((f) & O_ACCMODE) != O_RDONLY || ((f) & (O_CREAT | O_TRUNC)))
#define OPEN_FOLLOWS(f) (!((f) & O_NOFOLLOW) && ((f) & (O_CREAT | O_EXCL)) != (O_CREAT | O_EXCL))
// An open that would write there. O_CREAT alone, of a file that is there
// already, opens it, as on a read-only mount (iptables opens the image's
// /system/etc/xtables.lock so).
RT_NOSSP static int sys_open(long dirfd, long path, long f, char *b) {
  if (!OPEN_WRITES(f) || is_apex_list((const char *)path)) return 0;
  int follow = OPEN_FOLLOWS(f);
  if (!sys_at(dirfd, path, b, follow)) return 0;
  if ((f & O_ACCMODE) != O_RDONLY || (f & O_TRUNC)) return 1;
  const char *m = map_path((const char *)path, b, BUFSZ, 1);
  return m && sys_opened(dirfd, m, follow ? 0 : O_NOFOLLOW) < 0;
}
RT_NOSSP static long sys_write(long nr, const long a[6], char *b) {
  if (!G.sys_len) return 0;
  int ro = 0;
  switch (nr) {
    case __NR_openat: ro = sys_open(a[0], a[1], a[2], b); break;
#ifdef __NR_openat2
    case __NR_openat2: ro = sys_open(a[0], a[1], a[2] ? *(const long *)a[2] : 0, b); break;
#endif
    case __NR_mkdirat: case __NR_mknodat: case __NR_unlinkat:
      ro = sys_at(a[0], a[1], b, 0);
      break;
    case __NR_fchmodat:
#ifdef __NR_fchmodat2
    case __NR_fchmodat2:
#endif
      ro = sys_at(a[0], a[1], b, nr == __NR_fchmodat || !(a[3] & AT_SYMLINK_NOFOLLOW));
      break;
    case __NR_fchownat: ro = sys_at(a[0], a[1], b, !(a[4] & AT_SYMLINK_NOFOLLOW)); break;
    case __NR_utimensat:  // a NULL path: the fd itself
      ro = sys_at(a[0], a[1], b, !(a[3] & AT_SYMLINK_NOFOLLOW));
      break;
    case __NR_faccessat:
#ifdef __NR_faccessat2
    case __NR_faccessat2:
#endif
      ro = (a[2] & W_OK) && sys_at(a[0], a[1], b, 1);
      break;
    case __NR_symlinkat: ro = sys_at(a[1], a[2], b, 0); break;
#ifdef __NR_renameat
    case __NR_renameat:
#endif
    case __NR_renameat2:
      return sys_two(a[0], a[1], a[2], a[3], 0, b);
    case __NR_linkat:
      return sys_two(a[0], a[1], a[2], a[3], (a[4] & AT_SYMLINK_FOLLOW) != 0, b);
    case __NR_setxattr: case __NR_removexattr: case __NR_truncate:
      ro = sys_at(AT_FDCWD, a[0], b, 1);
      break;
    case __NR_lsetxattr: case __NR_lremovexattr:
      ro = sys_at(AT_FDCWD, a[0], b, 0);
      break;
    case __NR_fchmod: case __NR_fchown: case __NR_fsetxattr: case __NR_fremovexattr:
      ro = sys_fd(a[0]);
      break;
#ifdef __x86_64__
    case __NR_open: ro = sys_open(AT_FDCWD, a[0], a[1], b); break;
    case __NR_creat: ro = sys_open(AT_FDCWD, a[0], O_CREAT | O_WRONLY | O_TRUNC, b); break;
    case __NR_access: ro = (a[1] & W_OK) && sys_at(AT_FDCWD, a[0], b, 1); break;
    case __NR_chmod: case __NR_chown: case __NR_utime: case __NR_utimes:
      ro = sys_at(AT_FDCWD, a[0], b, 1);
      break;
    case __NR_mkdir: case __NR_mknod: case __NR_rmdir: case __NR_unlink: case __NR_lchown:
      ro = sys_at(AT_FDCWD, a[0], b, 0);
      break;
    case __NR_futimesat: ro = sys_at(a[0], a[1], b, 1); break;
    case __NR_symlink: ro = sys_at(AT_FDCWD, a[1], b, 0); break;
    case __NR_rename: return sys_two(AT_FDCWD, a[0], AT_FDCWD, a[1], 0, b);
    case __NR_link: return sys_two(AT_FDCWD, a[0], AT_FDCWD, a[1], 0, b);
#endif
  }
  return ro ? -EROFS : 0;
}

// open/openat/creat: the emulated files first, then the mapped path. A
// non-root guest process owns what it creates (owner.c).
// The tree's APEXes are activated before a boot: staging flattens each into
// /apex/<name> and writes /apex/apex-info-list.xml (mkguest, mos-unpack), as
// apexd would. init's second stage, with ro.apex.updatable false, activates
// flattened APEXes itself: it looks for APEX directories in /system/apex,
// finds the APEX files instead, and writes an empty list over the staged one.
// linkerconfig, run next, then counts no APEX as the system's, so none
// exports its public libraries (libnativeloader then can't find the ART
// namespace and zygote aborts). Writes to the list go to a VM file instead,
// and readers keep the staged list.

RT_NOSSP static long do_open(long dirfd, const char *path, long flags, long mode, char *b) {
  if (is_apex_list(path) && ((flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC))))
    path = "/.mos/apex-info-list.xml";
  int ctx = binder_ctx(path);
  if (ctx >= 0) return rt_binder_open(ctx, flags);
  if (is_pipe_dev(path)) return pipe_open(flags, b);
  if (is_modem_dev(path)) return modem_open(flags, b);
  if (is_as_dev(path)) return rt_as_open(flags);
  if (is_lsm_attr(path)) return open_lsm_attr(flags);
  const char *se = in_selinuxfs(path);
  if (se) {
    long r = selinuxfs_open(se, flags);
    if (r != -ENOENT) return r;
  }
  long sc = sysctl_open(path, flags, mode, b);
  if (sc != -ENOSYS) return sc;
  sc = self_stat_open(path, flags);
  if (sc != -ENOSYS) return sc;
  sc = status_open(path, flags, b);
  if (sc != -ENOSYS) return sc;
  sc = members_open(path, flags, b);
  if (sc != -ENOSYS) return sc;
  if (is_kmsg(path) && (flags & O_ACCMODE) != O_RDONLY) {  // one record per write, as the kernel's
    // (and never emptied: a character device ignores O_TRUNC, which a shell's
    // "echo ... > /dev/kmsg" asks for)
    flags = (flags | O_APPEND | O_CREAT) & ~(long)O_TRUNC;
    mode = 0600;
  }
  const char *m = map_path(path, b, BUFSZ, 1);
  if (path && !m) return -ENAMETOOLONG;
  int will = (flags & O_CREAT) && rt_own_will_create(dirfd, m);
  long r = rt_syscall(__NR_openat, dirfd, (long)m, flags, mode, 0, 0);
  if (r >= 0 && will) rt_own_created(r, 0);
  if (r == -ENXIO && is_input_path(path)) return input_open(m, flags, b);
  return r;
}

// Calls that create (dirfd, path) (mapped), and calls that remove a name.
RT_NOSSP static long with_create(long nr, const long a[6], long dirfd, const char *path) {
  int will = rt_own_will_create(dirfd, path);
  long r = SYSCALL6(nr, a);
  if (r == 0 && will) rt_own_created(dirfd, path);
  return r;
}
RT_NOSSP static long with_unlink(long nr, const long a[6], long dirfd, const char *path) {
  uint64_t key[2];
  int k = rt_own_unlinking(dirfd, path, key);
  long r = SYSCALL6(nr, a);
  if (r == 0 && k) rt_own_unlinked(key);
  return r;
}

// The SELinux label of every file: the host's is the app sandbox's (or none).
// One label for all files for now: init only needs one to compute a
// service's domain (see docs/M2b.md). Setting or removing labels succeeds and
// changes nothing.
#define SELINUX_XATTR "security.selinux"
static const char file_label[] = "u:object_r:system_file:s0";

RT_NOSSP static int is_se_xattr(long name) { return name && seq((const char *)name, SELINUX_XATTR); }

// The xattr calls (path or fd forms) on security.selinux; -ENOSYS for other
// names. Path calls get the mapped path.
RT_NOSSP static long se_xattr(long nr, const long a[6]) {
  if (!is_se_xattr(a[1])) return -ENOSYS;
  char st[256];  // struct stat
  long r;
  int fd_call = nr == __NR_fgetxattr || nr == __NR_fsetxattr || nr == __NR_fremovexattr;
  int nofollow = nr == __NR_lgetxattr || nr == __NR_lsetxattr || nr == __NR_lremovexattr;
  if (fd_call) r = rt_syscall(__NR_fstat, a[0], (long)st, 0, 0, 0, 0);
  else r = rt_syscall(__NR_newfstatat, AT_FDCWD, a[0], (long)st, nofollow ? AT_SYMLINK_NOFOLLOW : 0, 0, 0);
  if (r < 0) return r;
  if (nr == __NR_getxattr || nr == __NR_lgetxattr || nr == __NR_fgetxattr) {
    long size = a[3];
    if (size == 0) return sizeof file_label;
    if (size < (long)sizeof file_label) return -ERANGE;
    mcopy((void *)a[2], file_label, sizeof file_label);  // with the NUL, as the kernel's
    return sizeof file_label;
  }
  return 0;
}

// stat and friends: the guest's owners (owner.c), and the address space
// device's size (asdev.c) for an fd (fd -1: a path).
RT_NOSSP static long stat_call(long nr, const long a[6], int buf_arg, int statx, long fd) {
  long r = SYSCALL6(nr, a);
  if (r == 0) {
    if (statx) rt_own_fix_statx((void *)a[buf_arg]);
    else rt_own_fix_stat((void *)a[buf_arg]);
    rt_as_fix_stat(fd, (void *)a[buf_arg], statx);
  }
  return r;
}

// The fd an *at() stat call is about: dirfd itself with AT_EMPTY_PATH and "".
RT_NOSSP static long empty_path_fd(long dirfd, long path, long flags) {
  return (flags & AT_EMPTY_PATH) && path && !*(const char *)path ? (long)(int)dirfd : -1;
}

// Unix socket paths. The kernel keeps the path a socket was bound with and
// hands it back (getsockname, getpeername, accept), and Android checks it:
// libcutils takes a socket init passes a service only if its name is
// /dev/socket/<name>. Paths in the guest tree are named through the root fd
// every process of the VM has at the same number, which keeps them short
// (sun_path holds 107 bytes; an app's data directory is long) and the same
// for every process, and maps back: "/proc/self/fd/N" + the guest path.
static char root_fd_prefix[32];  // "/proc/self/fd/N", or empty
static size_t root_fd_prefix_len;

// Abstract unix socket names (sun_path[0] == 0) are the kernel's, one set per
// network namespace, so every VM and the app would share them: a second VM's
// phone process finds the first's com.android.internal.telephony bound and
// stops (PhoneFactory binds it to make sure it runs once), and the guest's
// apps would reach the phone's own adbd (jdwp-control). A VM's names carry a
// prefix of its own in the kernel (from its root's path), put on where a name
// goes in (bind, connect, sendto) and taken off where one comes back
// (getsockname, getpeername, accept). Left as they are: an autobound name (5
// hex digits, the kernel's choice, unique already) and one that has the
// prefix already (a datagram sender's address as recvfrom hands it back, to
// reply to). Not covered: sendmsg to an abstract address (a seccomp filter
// can't read msg_name), and recvfrom, recvmsg and /proc/net/unix show the
// kernel's names. (A network namespace per VM would do it all, as containers
// and gVisor have it, but an app can't make one; docs/M5.md.)
static char abs_pre[16];
static size_t abs_pre_len;
RT_NOSSP static int abs_autobound(const char *n, long k) {
  if (k != 5) return 0;
  for (int i = 0; i < 5; i++)
    if (!((n[i] >= '0' && n[i] <= '9') || (n[i] >= 'a' && n[i] <= 'f'))) return 0;
  return 1;
}
RT_NOSSP static int is_abstract(const void *addr, long len) {
  const struct sockaddr_un *su = (const struct sockaddr_un *)addr;
  return su && len > (long)offsetof(struct sockaddr_un, sun_path) && su->sun_family == AF_UNIX && !su->sun_path[0];
}
// The call nr with the abstract address a[ai] (length a[ai + 1]) named with
// the VM's prefix (built in b).
RT_NOSSP static long abstract_call(long nr, const long a[6], int ai, char *b) {
  const struct sockaddr_un *su = (const struct sockaddr_un *)a[ai];
  long off = (long)offsetof(struct sockaddr_un, sun_path), len = a[ai + 1], k = len - off - 1;
  const char *name = su->sun_path + 1;
  if (!abs_pre_len || len > (long)sizeof *su || abs_autobound(name, k) ||
      (k >= (long)abs_pre_len && mequal(name, abs_pre, abs_pre_len)))
    return SYSCALL6(nr, a);
  long nl = off + 1 + (long)abs_pre_len + k;
  if (nl > (long)sizeof *su) return -EINVAL;  // as for a name too long for sun_path
  struct sockaddr_un *o = (struct sockaddr_un *)b;
  o->sun_family = AF_UNIX;
  o->sun_path[0] = 0;
  mcopy(o->sun_path + 1, abs_pre, abs_pre_len);
  mcopy(o->sun_path + 1 + abs_pre_len, name, (size_t)k);
  long la[6];
  for (int i = 0; i < 6; i++) la[i] = a[i];
  la[ai] = (long)b;
  la[ai + 1] = nl;
  return SYSCALL6(nr, la);
}

// A unix socket address from the kernel, in place: the guest's path, or the
// abstract name without the VM's prefix. Returns the new length.
RT_NOSSP static long unix_unmap(struct sockaddr_un *su, long len) {
  long off = (long)offsetof(struct sockaddr_un, sun_path);
  if (is_abstract(su, len)) {
    long k = len - off - 1;
    if (!abs_pre_len || k < (long)abs_pre_len || !mequal(su->sun_path + 1, abs_pre, abs_pre_len)) return len;
    mmove_down(su->sun_path + 1, su->sun_path + 1 + abs_pre_len, (size_t)(k - (long)abs_pre_len));
    return len - (long)abs_pre_len;
  }
  if (su->sun_family != AF_UNIX || len <= off || su->sun_path[0] != '/') return len;
  ((char *)su)[len < (long)sizeof *su ? len : (long)sizeof *su - 1] = 0;
  char *p = su->sun_path;
  long n = (long)slen(p);
  if (root_fd_prefix_len && mequal(p, root_fd_prefix, root_fd_prefix_len) && p[root_fd_prefix_len] == '/') {
    mmove_down(p, p + root_fd_prefix_len, (size_t)(n - (long)root_fd_prefix_len) + 1);
    n -= (long)root_fd_prefix_len;
  } else {
    n = rt_unmap_path(p, n);
    p[n] = 0;
  }
  return off + n + 1;
}

// getsockname, getpeername, accept, accept4: the address with the guest's path.
RT_NOSSP static long sock_name_call(long nr, const long a[6], char *b) {
  if (!a[1] || !a[2]) return SYSCALL6(nr, a);
  unsigned ulen, klen = 128;  // a sockaddr_storage
  mcopy(&ulen, (const void *)a[2], sizeof ulen);
  for (int i = 0; i < 132; i++) b[i] = 0;
  long r = rt_syscall(nr, a[0], (long)b, (long)&klen, a[3], 0, 0);
  if (r < 0) return r;
  if (klen > 128) klen = 128;
  klen = (unsigned)unix_unmap((struct sockaddr_un *)b, klen);
  mcopy((void *)a[1], b, ulen < klen ? ulen : klen);
  mcopy((void *)a[2], &klen, sizeof klen);
  return r;
}

// A connection to the VM's pipe server. No server (a VM of its own, or one
// powered off): no device.
RT_NOSSP static long pipe_connect(long flags, char *b) {
  if (!root_fd_prefix_len) return -ENOENT;
  long s = rt_syscall(__NR_socket, AF_UNIX, SOCK_STREAM | ((flags & O_CLOEXEC) ? SOCK_CLOEXEC : 0), 0, 0, 0, 0);
  if (s < 0) return s;
  struct sockaddr_un *su = (struct sockaddr_un *)b;
  su->sun_family = AF_UNIX;
  mcopy(su->sun_path, root_fd_prefix, root_fd_prefix_len);
  mcopy(su->sun_path + root_fd_prefix_len, "/.mos/" RT_PIPE_SOCK, sizeof "/.mos/" RT_PIPE_SOCK);
  long r = rt_syscall(__NR_connect, s, (long)su, sizeof *su, 0, 0, 0);
  if (r == 0 && (flags & O_NONBLOCK)) r = rt_syscall(__NR_fcntl, s, F_SETFL, O_NONBLOCK, 0, 0, 0);
  if (r < 0) {
    rt_syscall(__NR_close, s, 0, 0, 0, 0, 0);
    return r == -ECONNREFUSED ? -ENOENT : r;  // -ENOENT also when nothing listens there
  }
  return s;
}

// The goldfish pipe device, opened: a connection to the VM's pipe server.
RT_NOSSP static long pipe_open(long flags, char *b) {
  long s = pipe_connect(flags, b);
  if (s >= 0) rt_let_renderer_read();  // it may become a rendering connection (asdev.c)
  return s;
}

// The modem's port, opened: a pipe connection already naming the modem, so
// the RIL's first bytes are its first AT command.
RT_NOSSP static long modem_open(long flags, char *b) {
  static const char name[] = "pipe:" RT_MODEM_SERVICE;  // with its NUL
  long s = pipe_connect(flags, b);
  if (s < 0) return s;
  long w = rt_syscall(__NR_sendto, s, (long)name, sizeof name, MSG_NOSIGNAL, 0, 0);
  if (w != (long)sizeof name) {
    rt_syscall(__NR_close, s, 0, 0, 0, 0, 0);
    return -ENOENT;
  }
  return s;
}

// An input device of the VM (input.c, inputsrv.c): a socket file in its
// /dev/input, which a plain open can't open (ENXIO). Opened: a connection to
// it, as the device's server expects. m is the mapped path.
RT_NOSSP static int is_input_path(const char *p) {
  return p && p[0] == '/' && rt_root_fd >= 0 && has_prefix(strip_lead(p), "/dev/input");
}
RT_NOSSP static long input_open(const char *m, long flags, char *b) {
  (void)b;  // m is in it
  struct sockaddr_un sa, *su = &sa;
  size_t n = slen(m);
  if (n >= sizeof su->sun_path) return -ENXIO;
  long s = rt_syscall(__NR_socket, AF_UNIX, SOCK_STREAM | ((flags & O_CLOEXEC) ? SOCK_CLOEXEC : 0), 0, 0, 0, 0);
  if (s < 0) return s;
  su->sun_family = AF_UNIX;
  mcopy(su->sun_path, m, n + 1);
  long r = rt_syscall(__NR_connect, s, (long)su, sizeof *su, 0, 0, 0);
  if (r == 0 && (flags & O_NONBLOCK)) r = rt_syscall(__NR_fcntl, s, F_SETFL, O_NONBLOCK, 0, 0, 0);
  if (r < 0) {
    rt_syscall(__NR_close, s, 0, 0, 0, 0, 0);
    return r == -ECONNREFUSED || r == -ENOENT ? -ENODEV : r;  // its server is gone
  }
  return s;
}

#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif

// bind/connect to a unix socket path: the mapped one, through the root fd if
// it is in the guest tree. Otherwise, if too long for sun_path, through its
// directory's fd (/proc/self/fd/N/name). The socket file a non-root process
// binds is its own.
// Netlink families an app's SELinux domain closes (docs/results/M4.md, 2a).
// The VM has no device hotplug (ueventd is a stand-in, its coldboot done at
// boot), so a uevent socket never gets a message, as gVisor's never does
// (pkg/sentry/socket/netlink/uevent): where the app may not open one, a
// route netlink socket stands in, which an app may open and which gets
// nothing it didn't ask for. vold and netd stop without one. Likewise for
// sock_diag: netd's traffic controller listens on one for socket destroy
// events and dereferences a null listener if it can't have one (Android
// 12's TrafficController::start); the VM's sockets are the app's, and it
// hears of none. And for netfilter: netd exits without its NFLOG listener
// (main.cpp: makeNFLogListener), which would hear of packets the VM's
// iptables rules log, and it has none yet (2d).
// What is sent on a stand-in never reaches route netlink, which would read
// it as its own (a sock_diag dump is RTM_NEWADDR there) or, on the phone,
// refuse it at the send (SELinux checks each message an app sends on a
// route socket: EINVAL for a type it doesn't know, which is netfilter's
// every one), and netd exits if its first NFLOG configuration can't be
// sent. So sendto() to a netlink address (the only one trapped: its 12
// bytes) on a stand-in is the runtime's: NFLOG configuration that asks for
// no answer goes nowhere and succeeds, as with a kernel whose NFLOG has
// nothing to log; anything else is refused at once (EACCES, an app may
// not), so no caller waits for an answer that never comes. A send without
// an address (send, write) reaches route netlink, which refuses an app's
// (netd logs it: its strict-mode socket, its socket destroyer).
// A stand-in never joins groups (route events aren't what its owner reads):
// the runtime keeps which fds are stand-ins, set or cleared at every netlink
// socket() and checked by the socket's inode, as the numbers are reused.
// And an app may not bind a route socket (the phone refuses it with or
// without multicast groups): a refused bind is retried without groups, and
// if that is refused too the socket stays unbound and the bind succeeds.
// The kernel gives an unbound netlink socket its port when it first sends,
// so requests still get their answers; a socket that only listens hears
// nothing. The VM's links and addresses are the app's and don't change
// while it runs, so nothing is lost yet; the events come with the VM's own
// network (M5). Where the host allows them (a shell, CI), they are the
// kernel's. A refused connect() of a stand-in to the kernel succeeds too
// (TrafficController connects its listener): its sends are the runtime's.
#define NETLINK_ROUTE_ 0
#define NETLINK_SOCK_DIAG_ 4
#define NETLINK_NETFILTER_ 12
#define NETLINK_KOBJECT_UEVENT_ 15
#define NL_STANDIN_FDS 1024
static uint64_t nl_standin[NL_STANDIN_FDS];  // socket inode << 8 | the family it stands for; 0: none
RT_NOSSP static uint64_t sock_ino(long fd) {
  struct stat st;
  return rt_syscall(__NR_fstat, fd, (long)&st, 0, 0, 0, 0) ? 0 : (uint64_t)st.st_ino;
}
// The family fd stands in for, or 0 if it isn't a stand-in.
RT_NOSSP static int nl_standin_proto(long fd) {
  if (fd < 0 || fd >= NL_STANDIN_FDS) return 0;
  uint64_t v = __atomic_load_n(&nl_standin[fd], __ATOMIC_RELAXED);
  return v && sock_ino(fd) == v >> 8 ? (int)(v & 0xff) : 0;
}
RT_NOSSP static long netlink_socket(const long a[6]) {
  long r = rt_syscall(__NR_socket, a[0], a[1], a[2], 0, 0, 0);
  uint64_t v = 0;
  if ((r == -EACCES || r == -EPERM) &&
      (a[2] == NETLINK_KOBJECT_UEVENT_ || a[2] == NETLINK_SOCK_DIAG_ || a[2] == NETLINK_NETFILTER_)) {
    r = rt_syscall(__NR_socket, AF_NETLINK, a[1], NETLINK_ROUTE_, 0, 0, 0);
    uint64_t ino = r >= 0 ? sock_ino(r) : 0;
    if (ino) v = ino << 8 | (uint64_t)a[2];
  }
  if (r >= 0 && r < NL_STANDIN_FDS) __atomic_store_n(&nl_standin[r], v, __ATOMIC_RELAXED);
  return r;
}
#define SOCKADDR_NL_LEN 12  // family, pad, pid, groups
RT_NOSSP static long netlink_bind(const long a[6], char *b) {
  int standin = nl_standin_proto(a[0]) != 0;
  long r = standin ? -EACCES : rt_syscall(__NR_bind, a[0], a[1], a[2], 0, 0, 0);
  uint32_t groups;
  if ((r != -EACCES && r != -EPERM) || a[2] < SOCKADDR_NL_LEN) return r;
  mcopy(&groups, (const char *)a[1] + 8, 4);
  if (groups || standin) {
    mcopy(b, (const void *)a[1], SOCKADDR_NL_LEN);
    b[8] = b[9] = b[10] = b[11] = 0;
    r = rt_syscall(__NR_bind, a[0], (long)b, SOCKADDR_NL_LEN, 0, 0, 0);
    if (r != -EACCES && r != -EPERM) return r;
  }
  return 0;  // unbound, as above
}
RT_NOSSP static long netlink_connect(const long a[6]) {
  long r = rt_syscall(__NR_connect, a[0], a[1], a[2], 0, 0, 0);
  return (r == -EACCES || r == -EPERM) && nl_standin_proto(a[0]) ? 0 : r;
}
// Messages NFLOG takes as configuration and doesn't answer unless asked:
// netfilter subsystem ULOG (4), NFULNL_MSG_CONFIG (1), without NLM_F_ACK.
#define NFLOG_CONFIG_TYPE (4 << 8 | 1)
#define NLM_F_ACK_ 4
RT_NOSSP static int nflog_config_only(const char *p, long len) {
  if (len < 16) return 0;
  while (len >= 16) {
    uint32_t hl;
    uint16_t type, flags;
    mcopy(&hl, p, 4);
    mcopy(&type, p + 4, 2);
    mcopy(&flags, p + 6, 2);
    if (hl < 16 || hl > (uint64_t)len || type != NFLOG_CONFIG_TYPE || (flags & NLM_F_ACK_)) return 0;
    long step = (long)((hl + 3) & ~3u);
    p += step;
    len -= step;
  }
  return 1;
}
RT_NOSSP static long netlink_sendto(const long a[6]) {
  int proto = nl_standin_proto(a[0]);
  uint16_t family;
  if (!proto || !a[4]) return SYSCALL6(__NR_sendto, a);
  mcopy(&family, (const void *)a[4], 2);
  if (family != AF_NETLINK) return SYSCALL6(__NR_sendto, a);
  return proto == NETLINK_NETFILTER_ && nflog_config_only((const char *)a[1], a[2]) ? a[2] : -EACCES;
}

RT_NOSSP static long unix_addr_call(long nr, const long a[6], char *b1, char *b2) {
  const struct sockaddr_un *su = (const struct sockaddr_un *)a[1];
  long len = a[2], off = (long)offsetof(struct sockaddr_un, sun_path);
  if (su && len >= 2 && su->sun_family == AF_NETLINK) return nr == __NR_bind ? netlink_bind(a, b1) : netlink_connect(a);
  // The VM has no vsock (the host's would reach the host's hypervisor
  // services). The emulator's pipe library tries it first, then opens the
  // pipe device; ENODEV is what a kernel without a vsock transport says.
  if (su && len >= 2 && su->sun_family == AF_VSOCK && nr == __NR_connect) return -ENODEV;
  if (is_abstract(su, len)) return abstract_call(nr, a, 1, b2);
  if (!su || len <= off || su->sun_family != AF_UNIX || su->sun_path[0] != '/') return SYSCALL6(nr, a);
  char gp[sizeof su->sun_path + 1];
  long n = len - off;
  if (n > (long)sizeof su->sun_path) n = sizeof su->sun_path;
  mcopy(gp, su->sun_path, (size_t)n);
  gp[n] = 0;
  const char *m = map_path(gp, b1, BUFSZ, 1);
  if (!m) return -ENAMETOOLONG;
  size_t ml = slen(m);
  if (m != b1) mcopy(b1, m, ml + 1);
  struct sockaddr_un *out = (struct sockaddr_un *)b2;
  out->sun_family = AF_UNIX;
  long dfd = -1;
  size_t rl = G.root_len;
  if (root_fd_prefix_len && rl && ml > rl && mequal(b1, G.root, rl) && b1[rl] == '/' &&
      root_fd_prefix_len + (ml - rl) < sizeof out->sun_path) {
    mcopy(out->sun_path, root_fd_prefix, root_fd_prefix_len);
    mcopy(out->sun_path + root_fd_prefix_len, b1 + rl, ml - rl + 1);
  } else if (ml < sizeof out->sun_path) {
    mcopy(out->sun_path, b1, ml + 1);
  } else {
    char *slash = b1 + ml;
    while (slash > b1 && *slash != '/') slash--;
    const char *name = slash + 1;
    size_t nl = slen(name);
    *slash = 0;
    dfd = rt_syscall(__NR_openat, AT_FDCWD, (long)(slash == b1 ? "/" : b1), O_PATH | O_DIRECTORY | O_CLOEXEC, 0, 0, 0);
    *slash = '/';
    if (dfd < 0) return dfd;
    char *o = out->sun_path;
    mcopy(o, "/proc/self/fd/", 14);
    o += 14;
    char digits[12];
    int k = 0;
    for (long v = dfd; v || !k; v /= 10) digits[k++] = (char)('0' + v % 10);
    while (k) *o++ = digits[--k];
    *o++ = '/';
    if ((size_t)(o - out->sun_path) + nl >= sizeof out->sun_path) {
      rt_syscall(__NR_close, dfd, 0, 0, 0, 0, 0);
      return -ENAMETOOLONG;
    }
    mcopy(o, name, nl + 1);
  }
  long r = rt_syscall(nr, a[0], (long)out, off + (long)slen(out->sun_path) + 1, 0, 0, 0);
  if (dfd >= 0) rt_syscall(__NR_close, dfd, 0, 0, 0, 0, 0);
  if (r == 0 && nr == __NR_bind) rt_own_created(AT_FDCWD, b1);
  return r;
}

// getsockopt(SOL_SOCKET, SO_PEERCRED or SO_PEERSEC), the only ones trapped:
// the peer's guest credentials (owner.c) and SELinux context.
RT_NOSSP static long peer_opt(const long a[6]) {
  unsigned *lenp = (unsigned *)a[4];
  if (a[2] == SO_PEERSEC) {
    int dom;
    unsigned dl = sizeof dom;
    long r = rt_syscall(__NR_getsockopt, a[0], SOL_SOCKET, SO_DOMAIN, (long)&dom, (long)&dl, 0);
    if (r < 0) return r;
    if (dom != AF_UNIX) return SYSCALL6(__NR_getsockopt, a);
    if (!lenp || !a[3]) return -EFAULT;
    if (*lenp < sizeof guest_secontext) {
      *lenp = sizeof guest_secontext;
      return -ERANGE;
    }
    mcopy((void *)a[3], guest_secontext, sizeof guest_secontext);
    *lenp = sizeof guest_secontext;
    return 0;
  }
  long r = SYSCALL6(__NR_getsockopt, a);
  if (r == 0 && lenp && *lenp >= sizeof(struct ucred)) {
    struct ucred *c = (struct ucred *)a[3];
    if (c->pid > 0) {
      unsigned u, g;
      rt_vm_peer_cred(c->pid, &u, &g);
      c->uid = u;
      c->gid = g;
      // init's pid is 1: its property service takes a set from pid 1 as
      // init's own (its restorecon thread reports "done" that way; any other
      // pid queues the restorecon again, forever).
      c->pid = (pid_t)rt_guest_pid(c->pid);
    }
  }
  return r;
}

// Limits and priorities the guest's root may set but the app may not: they
// succeed (and change nothing) for a process with the capability. The
// runtime's fds sit below the open-file limit, which therefore can't drop
// under them.
#define CAP_SYS_ADMIN_ 21
#define CAP_WAKE_ALARM_ 35
#define CAP_SYS_NICE_ 23
#define CAP_SYS_RESOURCE_ 24
RT_NOSSP static long rlimit_call(long nr, long a[6], char *b) {
  int res_arg = nr == __NR_prlimit64 ? 1 : 0, lim_arg = res_arg + 1;
  if (nr == __NR_prlimit64) a[0] = rt_host_pid(a[0]);
  if (nr == __NR_prlimit64 && a[0] && a[0] != rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0)) return SYSCALL6(nr, a);
  long old_arg = nr == __NR_getrlimit ? 1 : nr == __NR_prlimit64 ? 3 : -1;
  if (nr != __NR_getrlimit && a[lim_arg] && a[res_arg] == RLIMIT_NOFILE && rt_binder_ctl >= 0) {
    unsigned long lim[2], floor = (unsigned long)(rt_fd_base + RT_FD_SPAN);
    mcopy(lim, (const void *)a[lim_arg], sizeof lim);
    if (lim[0] < floor) lim[0] = floor;
    if (lim[1] < floor) lim[1] = floor;
    mcopy(b, lim, sizeof lim);
    a[lim_arg] = (long)b;
  }
  long r = SYSCALL6(nr, a);
  if (r == -EPERM && nr != __NR_getrlimit && rt_cred_capable(CAP_SYS_RESOURCE_)) r = 0;
  // The main thread's stack is RT_STACK_SIZE bytes (loader.c): bionic takes
  // the soft RLIMIT_STACK as its size (see self_stat_open), so no more.
  if (r == 0 && old_arg >= 0 && a[old_arg] && a[res_arg] == RLIMIT_STACK && rt_stack_start) {
    unsigned long lim[2];
    mcopy(lim, (const void *)a[old_arg], sizeof lim);
    if (lim[0] > RT_STACK_SIZE) {
      lim[0] = RT_STACK_SIZE;
      mcopy((void *)a[old_arg], lim, sizeof lim);
    }
  }
  return r;
}

// A filter the guest installs (minijail in the media daemons, zygote's for
// every app it starts) applies to the runtime's calls too: the broker's
// sockets, the emulated files. Each gets a prefix that lets calls from our
// stub through, as our own filter does (the kernel runs every filter and
// takes the strictest answer, so the guest's still decides for the guest's
// own calls). Its traps are marked (the top bit of their data, which keeps
// the rest: Chromium's sandbox numbers each of its traps there), so on_sigsys
// tells them from the app's filter's and delivers them to the guest as the
// kernel would.
#define RT_GUEST_TRAP 0x8000
#define GUEST_PREFIX 6
RT_NOSSP static long guest_filter(long nr, long a[6]) {
  if (nr == __NR_prctl ? a[1] != SECCOMP_MODE_FILTER : a[0] != SECCOMP_SET_MODE_FILTER) return SYSCALL6(nr, a);
  struct sock_fprog in, out;
  if (!a[2]) return -EFAULT;
  mcopy(&in, (const void *)a[2], sizeof in);
  if (!in.len || in.len > BPF_MAXINSNS - GUEST_PREFIX || !in.filter) return -EINVAL;
  size_t size = ((size_t)in.len + GUEST_PREFIX) * sizeof(struct sock_filter);
  long m = rt_syscall(__NR_mmap, 0, (long)size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (m < 0 && m > -4096) return m;
  struct sock_filter *f = (struct sock_filter *)m;
  uintptr_t s = (uintptr_t)rt_stub_start, e = (uintptr_t)rt_stub_end;
  const uint16_t ld = BPF_LD | BPF_W | BPF_ABS;
  f[0] = (struct sock_filter)BPF_STMT(ld, offsetof(struct seccomp_data, instruction_pointer) + 4);
  f[1] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)((uint64_t)s >> 32), 0, 4);
  f[2] = (struct sock_filter)BPF_STMT(ld, offsetof(struct seccomp_data, instruction_pointer));
  f[3] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, (uint32_t)s, 0, 2);
  f[4] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGT | BPF_K, (uint32_t)e, 1, 0);
  f[5] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
  mcopy(f + GUEST_PREFIX, in.filter, (size_t)in.len * sizeof *f);
  for (int i = GUEST_PREFIX; i < in.len + GUEST_PREFIX; i++)
    if (f[i].code == (BPF_RET | BPF_K) && (f[i].k & 0xffff0000u) == SECCOMP_RET_TRAP)
      f[i].k = SECCOMP_RET_TRAP | RT_GUEST_TRAP | (f[i].k & (RT_GUEST_TRAP - 1));
  out.len = (unsigned short)(in.len + GUEST_PREFIX);
  out.filter = f;
  long b[6] = {a[0], a[1], (long)&out, a[3], a[4], a[5]};
  long r = SYSCALL6(nr, b);
  rt_syscall(__NR_munmap, m, (long)size, 0, 0, 0, 0);
  return r;
}

#define NS_FLAGS (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | \
                  CLONE_NEWPID | CLONE_NEWNET | 0x80 /* CLONE_NEWTIME */)

// mount and umount: the guest's tree is one directory, which init's mounts
// (tmpfs on /apex and /linkerconfig, cgroups) would only hide. They succeed
// and change nothing, if the target exists. Bind mounts of one part of the
// tree on another are the exception: Android 11 and later find app data
// through them (init's /data/data on /data/user/0, which apps open as their
// data directory, and the /data_mirror views installd uses; /mnt/user/0 on
// /storage). They go in the VM's table (bind_path), as the kernel's mount
// table would hold them: a boot starts without any. A bind of a directory
// on one inside it, or the reverse, goes in too: init binds
// /linkerconfig/bootstrap on /linkerconfig in early-init, and the programs it
// starts before the APEXes are up (keystore2 at late-fs) link with that
// config. Its source is the tree's own directory, not a view through the
// mount it replaces (init's default namespace binds /linkerconfig/default
// on /linkerconfig). A bind of a directory on itself stays a no-op. In a
// namespace of the process's own (ns_state), binds and tmpfs mounts are its
// own (ns_bind, ns_tmpfs).
#define MS_REMOUNT_ 32
#define MS_BIND_ 4096
#define MS_PRIVATE_ (1 << 18)
#define MS_SLAVE_ (1 << 19)
// A clean guest path ("/a/b") in the tree: not /dev, /proc or /sys, no "//",
// "." or ".." components, no trailing slash, shorter than the table's paths.
RT_NOSSP static int bind_able(const char *p) {
  if (!p || p[0] != '/' || !p[1] || has_prefix(p, "/dev") || has_prefix(p, "/proc") || has_prefix(p, "/sys"))
    return 0;
  size_t i = 0;
  for (; p[i]; i++) {
    if (p[i] != '/') continue;
    if (p[i + 1] == '/' || !p[i + 1]) return 0;
    if (p[i + 1] == '.' && (p[i + 2] == '/' || !p[i + 2] || (p[i + 2] == '.' && (p[i + 3] == '/' || !p[i + 3]))))
      return 0;
  }
  return i < RT_BIND_PATH;
}

RT_NOSSP static long target_stat(const char *target, char *b1) {
  char st[256];
  const char *m = map_path(target, b1, BUFSZ, 1);
  if (!m) return target ? -ENAMETOOLONG : -EFAULT;
  return rt_syscall(__NR_newfstatat, AT_FDCWD, (long)m, (long)st, 0, 0, 0);
}

// A tmpfs in the process's own namespace: a new, empty directory in
// /.mos/ns, bound on dst.
RT_NOSSP static long ns_tmpfs(const char *dst, char *b1) {
  static unsigned seqno;
  char g[64] = "/.mos/ns";
  size_t gl = 8;
  if (G.root_len + sizeof g + 1 > BUFSZ) return -ENAMETOOLONG;
  mcopy(b1, G.root, G.root_len);
  mcopy(b1 + G.root_len, g, gl + 1);
  rt_syscall(__NR_mkdirat, AT_FDCWD, (long)b1, 0711, 0, 0, 0);
  unsigned long pid = (unsigned long)rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
  for (int tries = 0; tries < 64; tries++) {
    char d[24];
    int k = 0;
    size_t o = gl;
    g[o++] = '/';
    for (unsigned long v = pid; v || !k; v /= 10) d[k++] = (char)('0' + v % 10);
    while (k) g[o++] = d[--k];
    g[o++] = '.';
    for (unsigned long v = ++seqno; v || !k; v /= 10) d[k++] = (char)('0' + v % 10);
    while (k) g[o++] = d[--k];
    g[o] = 0;
    mcopy(b1 + G.root_len, g, o + 1);
    long r = rt_syscall(__NR_mkdirat, AT_FDCWD, (long)b1, 0751, 0, 0, 0);
    if (r == -EEXIST) continue;  // a dead process's, with our pid
    if (r) return r;
    rt_syscall(__NR_fchmodat, AT_FDCWD, (long)b1, 0751, 0, 0, 0);
    return ns_bind(g, dst);
  }
  return -EEXIST;
}

RT_NOSSP static long mount_call(const long a[6], char *b1, char *b2) {
  const char *src = (const char *)a[0], *dst = (const char *)a[1], *type = (const char *)a[2];
  if (ns_state == 1 && dst && seq(dst, "/") && (a[3] & (MS_SLAVE_ | MS_PRIVATE_))) ns_state = 2;
  if (ns_state == 2 && type && seq(type, "tmpfs") && !(a[3] & (MS_REMOUNT_ | MS_BIND_)) && bind_able(dst)) {
    long r = target_stat(dst, b1);
    return r ? r : ns_tmpfs(dst, b1);
  }
  if ((a[3] & MS_BIND_) && !(a[3] & MS_REMOUNT_) && bind_able(src) && bind_able(dst) && !seq(src, dst)) {
    struct stat ss, ds;
    size_t n = slen(src);
    const char *ms = b1, *md = map_path(dst, b2, BUFSZ, 1);
    if (!has_prefix(src, dst) && !has_prefix(dst, src)) ms = map_path(src, b1, BUFSZ, 1);
    else if (G.root_len + n + 1 <= BUFSZ) {  // nested: the tree's own directory
      mcopy(b1, G.root, G.root_len);
      mcopy(b1 + G.root_len, src, n + 1);
    } else ms = NULL;
    if (!ms || !md) return -ENAMETOOLONG;
    long r = rt_syscall(__NR_newfstatat, AT_FDCWD, (long)ms, (long)&ss, 0, 0, 0);
    if (!r) r = rt_syscall(__NR_newfstatat, AT_FDCWD, (long)md, (long)&ds, 0, 0, 0);
    if (r) return r;
    if (S_ISDIR(ss.st_mode) != S_ISDIR(ds.st_mode)) return S_ISDIR(ss.st_mode) ? -ENOTDIR : -EISDIR;
    return ns_state == 2 ? ns_bind(src, dst) : rt_vm_bind(src, dst);
  }
  return target_stat(dst, b1);
}

// In a namespace of its own, a process unmounts its own mounts; the VM's
// stay (for everyone: hiding one in this namespace only is not done).
RT_NOSSP static long umount_call(const char *target, char *b1) {
  if (ns_state == 2) {
    if (bind_able(target) && !ns_unbind(target)) return 0;
  } else if (bind_able(target) && !rt_vm_unbind(target)) {
    return 0;
  }
  return target_stat(target, b1);
}

// uname: the VM's kernel release and version (mkguest --kernel), as its
// /proc/version (vm_kernel_files); the host's where the tree has none.
#define UTS_LEN 65  // struct utsname: sysname, nodename, release, version, machine, domainname
RT_NOSSP static long uname_call(const long a[6], char *b) {
  long r = SYSCALL6(__NR_uname, a);
  static const char name[] = "/.mos/proc/uname";
  if (r || G.root_len + sizeof name > BUFSZ) return r;
  mcopy(b, G.root, G.root_len);
  mcopy(b + G.root_len, name, sizeof name);
  long fd = rt_syscall(__NR_openat, AT_FDCWD, (long)b, O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  char in[2 * UTS_LEN + 2];
  long n = rt_syscall(__NR_read, fd, (long)in, sizeof in, 0, 0, 0);
  rt_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
  char *uts = (char *)a[0];
  for (long i = 0, field = 2; i < n && field < 4; field++) {  // "<release>\n<version>\n"
    long e = i;
    while (e < n && in[e] != '\n') e++;
    if (e == n || e - i >= UTS_LEN) break;
    mcopy(uts + field * UTS_LEN, in + i, (size_t)(e - i));
    uts[field * UTS_LEN + (e - i)] = 0;
    i = e + 1;
  }
  return 0;
}

// ashmem, as libcutils makes it from a memfd (the VM sets sys.use_memfd: it
// has no /dev/ashmem): a region made read-only (ASharedMemory_setProt) is
// sealed F_SEAL_FUTURE_WRITE, which refuses writable shared mappings but
// not private ones. ashmem refuses both (EPERM), and code tells a read-only
// region by that: Chromium's ashmem_get_prot_region tries a writable private
// mapping of a region that isn't ashmem's (WebView's renderer stops if a
// region it made read-only maps writable). The filter traps writable private
// mappings of files; one of a memfd so sealed is refused, as by ashmem.
#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#define F_SEAL_FUTURE_WRITE_ 0x10
RT_NOSSP static int ashmem_ro(const long a[6]) {
  if (!(a[2] & PROT_WRITE) || !(a[3] & MAP_PRIVATE) || (a[3] & MAP_ANONYMOUS)) return 0;
  long seals = rt_syscall(__NR_fcntl, a[4], F_GET_SEALS, 0, 0, 0, 0);
  return seals > 0 && (seals & F_SEAL_FUTURE_WRITE_);
}

RT_NOSSP static long dispatch(long nr, long a[6], void *uc) {
  char b1[BUFSZ], b2[BUFSZ];
  const char *m;
  long ro = sys_write(nr, a, b1);
  if (ro) return ro;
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
    case __NR_setfsuid: case __NR_setfsgid: case __NR_capget: case __NR_capset:
    case __NR_prctl:  // the capability options and PR_SET_SECCOMP (see the filter)
      if (a[0] == PR_SET_SECCOMP) return guest_filter(nr, a);
      return rt_cred_call(nr, a);
    case __NR_seccomp:
      return guest_filter(nr, a);
    // The VM's pid 1 (above): init's real pid reads as 1, and 1 names init.
    // In init's main thread the tid is its pid; its other threads keep theirs.
    case __NR_getpid: case __NR_gettid:
      return rt_guest_pid(SYSCALL6(nr, a));
    case __NR_getppid: {
      long init = rt_vm_init_pid();
      if (init && rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0) == init) return 0;
      return rt_guest_pid(SYSCALL6(nr, a));
    }
    case __NR_kill: case __NR_tkill: case __NR_rt_sigqueueinfo:
#ifdef __NR_pidfd_open
    case __NR_pidfd_open:
#endif
      a[0] = rt_host_pid(a[0]);  // kill(-1): still every process of the app's
      break;
    case __NR_tgkill: case __NR_rt_tgsigqueueinfo:
      a[0] = rt_host_pid(a[0]);
      a[1] = rt_host_pid(a[1]);
      break;
    case __NR_uname:
      return uname_call(a, b1);
    // socket(PF_KEY): netd opens one and closes it at once, only to wait for
    // the kernel's synchronize_rcu() when it swaps its traffic statistics
    // maps (an app may not open one). The VM's bpf programs never run
    // (bpf.c), so there is nothing to wait for: a socket that does nothing
    // stands in. socket(AF_NETLINK): netlink_socket.
    case __NR_socket:
      if (a[0] == AF_KEY)
        return rt_syscall(__NR_socket, AF_UNIX, SOCK_DGRAM | (a[1] & (SOCK_CLOEXEC | SOCK_NONBLOCK)), 0, 0, 0, 0);
      return netlink_socket(a);
    // timerfd_create and timer_create on an alarm clock, the only ones
    // trapped: AlarmManager (system_server, which has CAP_WAKE_ALARM) arms its
    // alarms on timerfds, Bluetooth (CAP_WAKE_ALARM too) on a POSIX timer. They
    // tell the time as CLOCK_REALTIME and CLOCK_BOOTTIME do and differ only in
    // waking a suspended device, which a VM has no use for; the app may not
    // have them: their clocks stand in.
    case __NR_timerfd_create:
    case __NR_timer_create: {  // (timer_create: EOPNOTSUPP first on a host with no RTC to wake it)
      long r = SYSCALL6(nr, a);
      if ((r != -EPERM && r != -EOPNOTSUPP) || !rt_cred_capable(CAP_WAKE_ALARM_)) return r;
      a[0] = a[0] == CLOCK_REALTIME_ALARM ? CLOCK_REALTIME : CLOCK_BOOTTIME;
      break;
    }
    case __NR_bpf:
      return rt_bpf(a[0], a[1], a[2]);
    // fds in the runtime's range (the filter traps these calls only for them)
    // (and the address space device's and evdev commands on any fd)
    case __NR_ioctl: {
      long r = rt_as_ioctl((long)(unsigned int)a[0], (unsigned long)(unsigned int)a[1], a[2]);
      if (r != -ENOSYS) return r;
      r = rt_input_ioctl((long)(unsigned int)a[0], (unsigned long)(unsigned int)a[1], a[2]);
      if (r != -ENOSYS) return r;
      return rt_binder_ioctl((long)(unsigned int)a[0], (unsigned long)(unsigned int)a[1], a[2]);
    }
    case __NR_mmap:
      if (a[3] & MAP_ANONYMOUS) break;
      a[4] = (long)(unsigned int)a[4];
      if (ashmem_ro(a)) return -EPERM;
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
      return do_open(a[0], (const char *)a[1], a[2], a[3], b1);
#ifdef __x86_64__
    case __NR_open:
      return do_open(AT_FDCWD, (const char *)a[0], a[1], a[2], b1);
    case __NR_creat:
      return do_open(AT_FDCWD, (const char *)a[0], O_CREAT | O_WRONLY | O_TRUNC, a[1], b1);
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
    case __NR_rt_sigprocmask: {
      // The thread's mask is the one in the signal frame: returning from this
      // handler restores it, so a change made here with the real call would
      // be undone. The guest may not block SIGSYS (a trap while it is blocked
      // makes the kernel kill the process), nor, as with the kernel, SIGKILL
      // and SIGSTOP.
      if (a[3] != 8) return -EINVAL;
      unsigned long long *cur = (unsigned long long *)&((ucontext_t *)uc)->uc_sigmask, set = 0;
      if (a[1]) {
        mcopy(&set, (const void *)a[1], 8);
        if (a[0] != SIG_BLOCK && a[0] != SIG_UNBLOCK && a[0] != SIG_SETMASK) return -EINVAL;
      }
      unsigned long long old = *cur;
      if (a[2]) mcopy((void *)a[2], &old, 8);
      if (a[1]) {
        unsigned long long n = a[0] == SIG_BLOCK ? old | set : a[0] == SIG_UNBLOCK ? old & ~set : set;
        *cur = n & ~(SIGSYS_BIT | (1ULL << (SIGKILL - 1)) | (1ULL << (SIGSTOP - 1)));
      }
      return 0;
    }

    case __NR_execve:  // never returns on success (exec.c)
      return rt_exec(AT_FDCWD, (const char *)a[0], (char *const *)a[1], (char *const *)a[2], 0, uc);
    case __NR_execveat:
      return rt_exec(a[0], (const char *)a[1], (char *const *)a[2], (char *const *)a[3], a[4], uc);

    // clone, trapped with CLONE_VFORK or a new namespace. vfork: the child
    // shares the parent's memory until it execs, but our exec replaces the
    // memory image in place, which would destroy the parent's. Make it a fork
    // (the child gets a copy; the parent just doesn't wait). Only for clones
    // without a new stack: a child started on a new stack would resume inside
    // this handler on that stack. Namespaces: the VM is one already (init
    // starts some services in new ones); the child shares ours.
    case __NR_clone:
      if (a[1]) return -ENOSYS;
      if (a[0] & CLONE_VFORK) a[0] &= ~(long)(CLONE_VM | CLONE_VFORK);
      a[0] &= ~(long)NS_FLAGS;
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
    case __NR_unshare:
      if ((a[0] & CLONE_NEWNS) && !ns_state) ns_state = 1;
      a[0] &= ~(long)NS_FLAGS;
      if (!a[0]) return 0;
      break;
    case __NR_setns:
      return 0;
    case __NR_mount:
      return mount_call(a, b1, b2);
    case __NR_umount2:
      return umount_call((const char *)a[0], b1);

    // the guest's owners (owner.c)
    case __NR_newfstatat: {
      long fd = empty_path_fd(a[0], a[1], a[3]);
      MAP(1, b1);
      return stat_call(nr, a, 2, 0, fd);
    }
    case __NR_fstat:
      return stat_call(nr, a, 1, 0, (long)(int)a[0]);
#ifdef __NR_statx
    case __NR_statx: {
      long fd = empty_path_fd(a[0], a[1], a[2]);
      MAP(1, b1);
      return stat_call(nr, a, 4, 1, fd);
    }
#endif
    case __NR_fchownat:
      if (!a[1]) return -EFAULT;
      MAP(1, b1);
      return rt_own_chown(a[0], (const char *)a[1], a[2], a[3], a[4]);
    case __NR_fchown:
      return rt_own_chown(a[0], 0, a[1], a[2], 0);
    case __NR_mkdirat: case __NR_mknodat:
      MAP(1, b1);
      return with_create(nr, a, a[0], (const char *)a[1]);
    case __NR_symlinkat:  // (target, newdirfd, linkpath)
      MAP_TARGET(0, b1);
      MAP(2, b2);
      return with_create(nr, a, a[1], (const char *)a[2]);
    case __NR_unlinkat: {
      int cg = (a[2] & AT_REMOVEDIR) && in_cgroups((const char *)a[1]);
      MAP(1, b1);
      long r = cg ? cgroup_rmdir(a[0], (const char *)a[1]) : 0;
      return r ? r : with_unlink(nr, a, a[0], (const char *)a[1]);
    }
    case __NR_renameat2:
#ifdef __NR_renameat
    case __NR_renameat:
#endif
      MAP(1, b1);
      MAP(3, b2);
      if (nr == __NR_renameat2 && (a[4] & RENAME_EXCHANGE)) break;
      return with_unlink(nr, a, a[2], (const char *)a[3]);
    case __NR_linkat:
      MAP(1, b1);
      MAP(3, b2);
      break;

    case __NR_getxattr: case __NR_lgetxattr: case __NR_setxattr: case __NR_lsetxattr:
    case __NR_removexattr: case __NR_lremovexattr: {
      MAP(0, b1);
      long r = se_xattr(nr, a);
      if (r != -ENOSYS) return r;
      break;
    }
    case __NR_fgetxattr: case __NR_fsetxattr: case __NR_fremovexattr: {
      long r = se_xattr(nr, a);
      if (r != -ENOSYS) return r;
      break;
    }

    case __NR_bind: case __NR_connect:
      return unix_addr_call(nr, a, b1, b2);
    case __NR_sendto:  // with an address: a netlink one, or an abstract name
      if (is_abstract((const void *)a[4], a[5])) return abstract_call(nr, a, 4, b1);
      return netlink_sendto(a);
    case __NR_getsockname: case __NR_getpeername: case __NR_accept: case __NR_accept4:
      return sock_name_call(nr, a, b1);
    case __NR_getsockopt:
      return peer_opt(a);

    case __NR_getdents64:
      return getdents_call(a, b1);
    case __NR_getrlimit: case __NR_setrlimit: case __NR_prlimit64:
      return rlimit_call(nr, a, b1);
    // Priorities: init.rc raises RLIMIT_NICE to 40 for every process (setrlimit
    // above pretends it did), which lets any process raise its threads'
    // priority (HandlerThread does): what the host's limit refuses (EACCES)
    // succeeds without effect, as do other processes' with CAP_SYS_NICE.
    case __NR_setpriority: {
      if (a[0] == 0 /* PRIO_PROCESS */) a[1] = rt_host_pid(a[1]);
      long r = SYSCALL6(nr, a);
      return r == -EACCES || (r == -EPERM && rt_cred_capable(CAP_SYS_NICE_)) ? 0 : r;
    }
    // Real-time scheduling (SCHED_FIFO, SCHED_RR) for a thread of a process
    // with CAP_SYS_NICE: Bluetooth (zygote gives it the capability) creates
    // its timer and audio threads so, and bionic's pthread_create fails when
    // the policy is refused. The app may not (its RLIMIT_RTPRIO is 0): the
    // call succeeds and the thread keeps its normal policy.
    case __NR_sched_setscheduler: case __NR_sched_setparam: case __NR_sched_setattr: {
      a[0] = rt_host_pid(a[0]);
      long r = SYSCALL6(nr, a);
      return r == -EPERM && rt_cred_capable(CAP_SYS_NICE_) ? 0 : r;
    }
    case __NR_ioprio_set: {
      if (a[0] == 1 /* IOPRIO_WHO_PROCESS */) a[1] = rt_host_pid(a[1]);
      long r = SYSCALL6(nr, a);
      return r == -EPERM && (rt_cred_capable(CAP_SYS_ADMIN_) || rt_cred_capable(CAP_SYS_NICE_)) ? 0 : r;
    }

    case __NR_faccessat: case __NR_fchmodat: case __NR_utimensat:
    case __NR_inotify_add_watch: case __NR_name_to_handle_at:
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

    case __NR_statfs:
      if (in_selinuxfs((const char *)a[0]) || in_bpffs((const char *)a[0])) {
        unsigned long magic = in_bpffs((const char *)a[0]) ? BPF_FS_MAGIC_ : SELINUX_MAGIC;
        MAP(0, b1);
        long r = rt_syscall(nr, a[0], a[1], 0, 0, 0, 0);
        if (r == 0) mcopy((void *)a[1], &magic, sizeof magic);  // f_type, the first field
        return r;
      }
      MAP(0, b1);
      break;
    case __NR_truncate: case __NR_chdir: case __NR_chroot:
    case __NR_acct: case __NR_listxattr: case __NR_llistxattr:
#ifdef __x86_64__
    case __NR_access: case __NR_chmod: case __NR_utime:
    case __NR_utimes: case __NR_uselib:
#endif
      MAP(0, b1);
      break;

#ifdef __x86_64__
    case __NR_stat: case __NR_lstat:
      MAP(0, b1);
      return stat_call(nr, a, 1, 0, -1);
    case __NR_chown: case __NR_lchown:
      MAP(0, b1);
      return rt_own_chown(AT_FDCWD, (const char *)a[0], a[1], a[2], nr == __NR_lchown ? AT_SYMLINK_NOFOLLOW : 0);
    case __NR_mkdir: case __NR_mknod:
      MAP(0, b1);
      return with_create(nr, a, AT_FDCWD, (const char *)a[0]);
    case __NR_unlink: case __NR_rmdir: {
      int cg = nr == __NR_rmdir && in_cgroups((const char *)a[0]);
      MAP(0, b1);
      long r = cg ? cgroup_rmdir(AT_FDCWD, (const char *)a[0]) : 0;
      return r ? r : with_unlink(nr, a, AT_FDCWD, (const char *)a[0]);
    }
    case __NR_readlink:
      return do_readlink(AT_FDCWD, (const char *)a[0], (char *)a[1], a[2], b1, b2);
    case __NR_rename:
      MAP(0, b1);
      MAP(1, b2);
      return with_unlink(nr, a, AT_FDCWD, (const char *)a[1]);
    case __NR_link:
      MAP(0, b1);
      MAP(1, b2);
      break;
    case __NR_symlink:  // (target, linkpath)
      MAP_TARGET(0, b1);
      MAP(1, b2);
      return with_create(nr, a, AT_FDCWD, (const char *)a[1]);
#endif
  }
  return rt_syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]);
#undef MAP
#undef MAP_TARGET
}

// A note in the VM's kernel log (/dev/kmsg, the tree's .mos/kmsg) the first
// time in a process that a filter other than ours traps one of its calls:
// the guest's own (Chromium's sandbox) or the app's. One note per call and
// trap data, at most NOTE_MAX a process. Chromium's sandbox ends a process
// with a SIGSEGV on a call it refuses, and its renderer leaves no tombstone
// (it may not reach tombstoned, and crashpad's handler needs ptrace): the
// note names the call. The Full VM report lists them.
#define NOTE_MAX 32
static long note_pid;
static int note_n;
static unsigned note_key[NOTE_MAX];
RT_NOSSP static void note_trap(const char *who, const siginfo_t *si, unsigned data, ucontext_t *uc) {
  long pid = rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0);
  if (pid != note_pid) note_pid = pid, note_n = 0;  // a new process (fork copies the table)
  unsigned key = (unsigned)si->si_syscall << 16 | (data & 0xffff);
  for (int i = 0; i < note_n; i++)
    if (note_key[i] == key) return;
  if (note_n >= NOTE_MAX) return;
  note_key[note_n++] = key;
  char m[256];
  int n = put_str(m, "<4>mos-run: pid ");
  n += put_dec(m + n, (unsigned long)pid);
  n += put_str(m + n, " tid ");
  n += put_dec(m + n, (unsigned long)rt_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0));
  n += put_str(m + n, ": ");
  n += put_str(m + n, who);
  n += put_str(m + n, " trapped call ");
  n += put_dec(m + n, (unsigned long)si->si_syscall);
  n += put_str(m + n, " (");
  for (int i = 0; i < 3; i++) {
    if (i) m[n++] = ' ';
    n += put_hex(m + n, (unsigned long)ARG(uc, i));
  }
  n += put_str(m + n, "), data ");
  n += put_dec(m + n, data);
  m[n++] = '\n';
  static const char kmsg[] = "/.mos/kmsg";
  char p[RT_ROOT_MAX + sizeof kmsg];
  if (G.root_len + sizeof kmsg > sizeof p) return;
  mcopy(p, G.root, G.root_len);
  mcopy(p + G.root_len, kmsg, sizeof kmsg);
  long fd = rt_syscall(__NR_openat, AT_FDCWD, (long)p, O_WRONLY | O_APPEND | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return;
  rt_syscall(__NR_write, fd, (long)m, n, 0, 0, 0);
  rt_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
}

// The seal that makes the VM's ashmem read-only (libcutils on memfd,
// ASharedMemory_setProt: F_ADD_SEALS with F_SEAL_FUTURE_WRITE) stands in for
// the ashmem ioctl a device makes (ASHMEM_SET_PROT_MASK), which a sandbox
// allows: Chromium's lets every ioctl through on Android. Chromium 91's (the
// image's WebView) allows only the seal, grow and shrink seals, and crashes
// the renderer on this one; Chromium allows it from 101 (crbug.com/1299437,
// from Waydroid, which has ashmem on memfd too). When a guest's filter traps
// this call, the runtime carries it out, as that later rule does.
#define F_ADD_SEALS_ 1033
RT_NOSSP static int ashmem_seal(long nr, ucontext_t *uc) {
  const unsigned long seals = 1 | 2 | 4 | F_SEAL_FUTURE_WRITE_;  // seal, shrink, grow, future write
  return nr == __NR_fcntl && (int)ARG(uc, 1) == F_ADD_SEALS_ &&
         ((unsigned long)ARG(uc, 2) & F_SEAL_FUTURE_WRITE_) && !((unsigned long)ARG(uc, 2) & ~seals);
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
    if (si->si_errno & RT_GUEST_TRAP) {  // the guest's own (guest_filter): as the kernel would
      si->si_errno &= RT_GUEST_TRAP - 1;
      if (ashmem_seal(si->si_syscall, uc)) {
        note_trap("its own seccomp filter (ashmem's read-only seal: carried out)", si,
                  (unsigned)si->si_errno, uc);
        SET_RET(uc, rt_syscall(__NR_fcntl, ARG(uc, 0), ARG(uc, 1), ARG(uc, 2), 0, 0, 0));
        return;
      }
      note_trap("its own seccomp filter", si, (unsigned)si->si_errno, uc);
      forward_sigsys(sig, si, ucv);
      return;
    }
    // The app's (the host's) filter: the guest made a call apps may not
    // make, and gets an error rather than the app's death.
    note_trap("the app's seccomp filter (ENOSYS)", si, (unsigned)si->si_errno, uc);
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
#define BPF_MAX 256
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
#define AND(k) bpf_op(b, BPF_ALU | BPF_AND | BPF_K, (k), 0, 0)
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
  if (rt_root_fd >= 0) {
    snprintf(root_fd_prefix, sizeof root_fd_prefix, "/proc/self/fd/%d", rt_root_fd);
    root_fd_prefix_len = strlen(root_fd_prefix);
  }
  if (G.root_len) {  // the VM's abstract socket names: FNV-1a of its root's path
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < G.root_len; i++) h = (h ^ (unsigned char)G.root[i]) * 16777619u;
    snprintf(abs_pre, sizeof abs_pre, "%08x.", h);
    abs_pre_len = strlen(abs_pre);
  }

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
  // clone(): trap only with CLONE_VFORK or namespace flags (argument 0 on
  // both arches).
  JEQ(__NR_clone, 0, 2);
  LD(ARG_LO(0));
  JSET(CLONE_VFORK | NS_FLAGS, TO_CHECK, TO_ALLOW);
  // prctl(): the capability options (cred.c), and installing a filter.
  static const uint32_t cap_prctls[] = {PR_GET_KEEPCAPS, PR_SET_KEEPCAPS, PR_CAPBSET_READ, PR_CAPBSET_DROP,
                                        PR_GET_SECUREBITS, PR_SET_SECUREBITS, PR_CAP_AMBIENT,
                                        PR_SET_SECCOMP};  // and the guest's own filters
  int ncap = (int)(sizeof cap_prctls / sizeof *cap_prctls);
  JEQ(__NR_prctl, 0, ncap + 1);
  LD(ARG_LO(0));
  for (int k = 0; k < ncap; k++) JEQ(cap_prctls[k], TO_CHECK, k == ncap - 1 ? TO_ALLOW : 0);
  // getsockopt(SOL_SOCKET, SO_PEERCRED or SO_PEERSEC).
  JEQ(__NR_getsockopt, 0, 5);
  LD(ARG_LO(1));
  JEQ(SOL_SOCKET, 0, TO_ALLOW);
  LD(ARG_LO(2));
  JEQ(SO_PEERCRED, TO_CHECK, 0);
  JEQ(SO_PEERSEC, TO_CHECK, TO_ALLOW);
  // socket(): PF_KEY and netlink (see dispatch).
  JEQ(__NR_socket, 0, 3);
  LD(ARG_LO(0));
  JEQ(AF_KEY, TO_CHECK, 0);
  JEQ(AF_NETLINK, TO_CHECK, TO_ALLOW);
  // sendto() with an address: a netlink one, on a netlink stand-in, is the
  // runtime's; an abstract unix name gets the VM's prefix (see dispatch).
  // (send() and a connected socket's sendto have none.)
  JEQ(__NR_sendto, 0, 2);
  LD(ARG_LO(5));
  JEQ(0, TO_ALLOW, TO_CHECK);
  // timerfd_create(): the alarm clocks (see dispatch).
  JEQ(__NR_timerfd_create, 0, 3);
  LD(ARG_LO(0));
  JEQ(CLOCK_REALTIME_ALARM, TO_CHECK, 0);
  JEQ(CLOCK_BOOTTIME_ALARM, TO_CHECK, TO_ALLOW);
  // timer_create(): the same.
  JEQ(__NR_timer_create, 0, 3);
  LD(ARG_LO(0));
  JEQ(CLOCK_REALTIME_ALARM, TO_CHECK, 0);
  JEQ(CLOCK_BOOTTIME_ALARM, TO_CHECK, TO_ALLOW);
  // ioctl(): on the runtime's fds (binder), and in a VM with the goldfish
  // address space's commands on any fd (its fds are memfds of the guest's:
  // asdev.c) and the evdev ones, type 'E' (the VM's input devices are
  // sockets: input.c).
  if (rt_binder_ctl >= 0 || rt_root_fd >= 0) {
    int fds = rt_binder_ctl >= 0, cmds = rt_root_fd >= 0 ? RT_AS_NCMDS : 0;
    uint32_t lo = (uint32_t)rt_fd_base, hi = lo + RT_FD_SPAN;
    JEQ(__NR_ioctl, 0, (fds ? 3 : 0) + 1 + (cmds ? cmds + 2 : 1));
    if (fds) {
      LD(ARG_LO(0));
      JGE(lo, 0, 1);         // below the range: on to the command
      JGE(hi, 0, TO_CHECK);  // in it: trap
    }
    LD(ARG_LO(1));
    for (int k = 0; k < cmds; k++) JEQ(rt_as_cmds[k], TO_CHECK, 0);
    if (cmds) {
      AND(0xff00);
      JEQ('E' << 8, TO_CHECK, TO_ALLOW);
    }
    if (!cmds) RET(SECCOMP_RET_ALLOW);
  }
  // mmap(): on the runtime's fds (binder), and writable private mappings of
  // a file (ashmem_ro; fd -1 is anonymous).
  {
    uint32_t lo = (uint32_t)rt_fd_base, hi = lo + RT_FD_SPAN;
    int fds = rt_binder_ctl >= 0;
    JEQ(__NR_mmap, 0, (fds ? 2 : 0) + 7);
    LD(ARG_LO(4));
    if (fds) {
      JGE(lo, 0, 1);               // below the range: on to the flags
      JGE(hi, 0, TO_CHECK);        // in it: trap
    }
    JEQ(0xffffffffu, TO_ALLOW, 0);
    LD(ARG_LO(2));
    JSET(PROT_WRITE, 0, TO_ALLOW);
    LD(ARG_LO(3));
    JSET(MAP_ANONYMOUS, TO_ALLOW, 0);
    JSET(MAP_PRIVATE, TO_CHECK, TO_ALLOW);
  }
  if (rt_binder_ctl >= 0) {
    uint32_t lo = (uint32_t)rt_fd_base, hi = lo + RT_FD_SPAN;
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
