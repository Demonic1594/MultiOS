// The guest's view of file ownership, and the state a VM's processes share.
//
// Every file the guest creates really belongs to the host app's uid, but
// Android userspace checks owners: bionic refuses property files that root
// doesn't own, and init chowns sockets and files to the uids of the services
// that use them. So owners are the guest's: a table keyed by (st_dev, st_ino)
// holds the uid and gid of each file chowned (or created by a non-root guest
// process); a file of the app's with no entry belongs to root:root. Files
// that aren't the app's keep their real owners unless chowned. stat reports
// these owners; chown changes the table under the kernel's rules, with
// CAP_CHOWN from the guest's capabilities (cred.c); entries go when a file's
// last name is removed.
//
// The table lives in a file in the guest tree (.mos/vmstate), mapped shared by
// mos-run before the guest starts, so every guest process inherits it and
// in-process exec keeps it. Readers take no lock; writers take a spinlock
// whose holder is a thread id, taken over if that thread is gone. The file
// also holds the guest credentials of each process by pid, for SO_PEERCRED.
// The tree's own (dev, ino) is recorded: a copied tree starts afresh. Last,
// the VM's bind mounts (intercept.c), which a boot clears like the kernel's.
//
// rt_vm_setup is host code (before the guest starts); the rest runs inside
// the SIGSYS handler: freestanding (see rt.h).
#define _GNU_SOURCE
#include "rtlib.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#define VM_MAGIC 0x4d4f5356u  // "VSOM"
#define VM_VERSION 1
#define OWN_N 65536  // power of two
#define CRED_N 4096  // power of two
#define USED (1ULL << 63)
#define TOMB (~0ULL)

struct own_ent {
  uint64_t dev, ino, ids;  // dev | USED (0: empty, TOMB: deleted); ids = uid | gid << 32
};
struct cred_ent {
  int32_t pid;
  uint32_t uid, gid, pad;
  uint64_t start;  // the process's start time: a reused pid isn't the same process
};
#define MNT_N 32
#define MNT_PATH RT_BIND_PATH
struct mnt_ent {
  int32_t used;  // set last when added, cleared first when removed
  char target[MNT_PATH], source[MNT_PATH];  // clean guest paths
};
struct vmstate {
  uint32_t magic, version;
  uint64_t root_dev, root_ino;
  int32_t lock;      // tid of the writer holding it, or 0
  int32_t init_pid;  // the real pid of the VM's init (its pid 1), or 0
  struct own_ent own[OWN_N];
  struct cred_ent cred[CRED_N];
  struct mnt_ent mnt[MNT_N];  // added after version 1's layout: a file from before reads as no mounts
};

static struct vmstate *V;
unsigned rt_host_uid;

// ---- setup (host code) ---------------------------------------------------------
// The VM's state file, and the parts of the guest's /dev that the kernel would
// have made by the time init's second stage runs (/dev/socket). Returns 0 or
// -errno; without it, the guest still runs, with owners as root:root.
int rt_vm_setup(const char *root) {
  char p[RT_ROOT_MAX + 64];
  struct stat rs;
  rt_host_uid = (unsigned)getuid();
  if (stat(*root ? root : "/", &rs)) return -errno;
  snprintf(p, sizeof p, "%s/dev", root);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/dev/socket", root);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/.mos", root);
  mkdir(p, 0700);
  snprintf(p, sizeof p, "%s/.mos/vmstate", root);
  int fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (fd < 0) return -errno;
  if (ftruncate(fd, sizeof(struct vmstate))) {
    int e = errno;
    close(fd);
    return -e;
  }
  void *m = mmap(NULL, sizeof(struct vmstate), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  close(fd);
  if (m == MAP_FAILED) return -errno;
  struct vmstate *v = m;
  if (v->magic != VM_MAGIC || v->version != VM_VERSION || v->root_dev != (uint64_t)rs.st_dev ||
      v->root_ino != (uint64_t)rs.st_ino) {
    memset(v, 0, sizeof *v);
    v->root_dev = rs.st_dev;
    v->root_ino = rs.st_ino;
    v->version = VM_VERSION;
    __atomic_store_n(&v->magic, VM_MAGIC, __ATOMIC_RELEASE);
  }
  V = v;
  return 0;
}

RT_NOSSP static long own_set(uint64_t dev, uint64_t ino, unsigned uid, unsigned gid, int drop);

static int wipe_one(const char *path, const struct stat *st, int type, struct FTW *f) {
  (void)type;
  if (f->level == 0) return 0;  // /dev itself stays
  own_set(st->st_dev, st->st_ino, 0, 0, 1);
  remove(path);
  return 0;
}

// A boot: what lives in the kernel's memory starts empty. The guest's /dev (a
// tmpfs on a device: init creates the property area and its sockets afresh,
// with O_EXCL), the kernel tunables the guest set, the kernel log, the bpf
// objects and the process table. Host code, after
// rt_vm_setup.
int rt_vm_boot(const char *root) {
  char p[RT_ROOT_MAX + 64];
  if (!V) return -ENOENT;
  snprintf(p, sizeof p, "%s/dev", root);
  nftw(p, wipe_one, 16, FTW_DEPTH | FTW_PHYS);
  snprintf(p, sizeof p, "%s/.mos/sysctl", root);
  nftw(p, wipe_one, 16, FTW_DEPTH | FTW_PHYS);
  // The tmpfs mounts of processes' own namespaces (intercept.c: ns_tmpfs).
  snprintf(p, sizeof p, "%s/.mos/ns", root);
  nftw(p, wipe_one, 16, FTW_DEPTH | FTW_PHYS);
  // The VM's bpf objects and its bpffs (bpf.c): the kernel's memory.
  snprintf(p, sizeof p, "%s/.mos/bpf", root);
  nftw(p, wipe_one, 16, FTW_DEPTH | FTW_PHYS);
  snprintf(p, sizeof p, "%s/sys/fs/bpf", root);
  nftw(p, wipe_one, 16, FTW_DEPTH | FTW_PHYS);
  snprintf(p, sizeof p, "%s/sys", root);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/sys/fs", root);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/sys/fs/bpf", root);
  mkdir(p, 01777);
  // Its cgroup v2 hierarchy, which init sets up (intercept.c).
  snprintf(p, sizeof p, "%s/sys/fs/cgroup", root);
  nftw(p, wipe_one, 16, FTW_DEPTH | FTW_PHYS);
  mkdir(p, 0755);
  // Its network interfaces, as sysfs lists them: only its loopback. netd
  // stops (after a minute's sleep, holding up system_server) when it can't
  // list /sys/class/net, which an app's domain may not (docs/M4.md); the
  // host's would give its interfaces away. The VM's own come with M5.
  snprintf(p, sizeof p, "%s/sys/class", root);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/sys/class/net", root);
  nftw(p, wipe_one, 16, FTW_DEPTH | FTW_PHYS);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/sys/class/net/lo", root);
  mkdir(p, 0755);
  static const char *const lo[][2] = {
    {"ifindex", "1\n"}, {"type", "772\n"}, {"mtu", "65536\n"}, {"flags", "0x9\n"},
    {"address", "00:00:00:00:00:00\n"}, {"operstate", "unknown\n"}, {"carrier", "1\n"},
  };
  for (size_t i = 0; i < sizeof lo / sizeof *lo; i++) {
    snprintf(p, sizeof p, "%s/sys/class/net/lo/%s", root, lo[i][0]);
    int f = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (f >= 0) {
      if (write(f, lo[i][1], strlen(lo[i][1])) < 0) {}
      close(f);
    }
  }
  // Its FUSE connections: none at boot. vold aborts them all when zygote
  // restarts, and dies (an uncaught filesystem_error) if it can't list them.
  snprintf(p, sizeof p, "%s/sys/fs/fuse", root);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/sys/fs/fuse/connections", root);
  nftw(p, wipe_one, 16, FTW_DEPTH | FTW_PHYS);
  mkdir(p, 0755);
  snprintf(p, sizeof p, "%s/.mos/kmsg", root);
  int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd >= 0) close(fd);
  snprintf(p, sizeof p, "%s/dev/socket", root);
  mkdir(p, 0755);
  // The input devices' directory, as the kernel's devtmpfs has it: the
  // framework's EventHub watches it and stops without it (docs/M4.md).
  snprintf(p, sizeof p, "%s/dev/input", root);
  mkdir(p, 0755);
  memset(V->cred, 0, sizeof V->cred);
  memset(V->mnt, 0, sizeof V->mnt);
  return 0;
}

// ---- the table ------------------------------------------------------------------
RT_NOSSP static uint64_t hash(uint64_t a, uint64_t b) {
  uint64_t h = a * 0x9E3779B97F4A7C15ULL ^ b * 0xC2B2AE3D27D4EB4FULL;
  return h ^ (h >> 29);
}

RT_NOSSP static long tid_(void) { return rt_syscall(__NR_gettid, 0, 0, 0, 0, 0, 0); }

RT_NOSSP static void lock(void) {
  int32_t me = (int32_t)tid_();
  for (int i = 1;; i++) {
    int32_t cur = 0;
    if (__atomic_compare_exchange_n(&V->lock, &cur, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    // Held: by a thread that died holding it? Take it over.
    if (i % 1024 == 0 && rt_syscall(__NR_kill, cur, 0, 0, 0, 0, 0) == -ESRCH &&
        __atomic_compare_exchange_n(&V->lock, &cur, me, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
      return;
    rt_syscall(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
  }
}
RT_NOSSP static void unlock(void) { __atomic_store_n(&V->lock, 0, __ATOMIC_RELEASE); }

RT_NOSSP static struct own_ent *own_find(uint64_t dev, uint64_t ino) {
  if (!V) return 0;
  uint64_t key = dev | USED;
  for (uint64_t i = hash(dev, ino), n = 0; n < OWN_N; i++, n++) {
    struct own_ent *e = &V->own[i & (OWN_N - 1)];
    uint64_t d = __atomic_load_n(&e->dev, __ATOMIC_ACQUIRE);
    if (!d) return 0;  // the end of the chain
    if (d == key && __atomic_load_n(&e->ino, __ATOMIC_RELAXED) == ino) return e;
  }
  return 0;
}

// Set (dev, ino)'s owner, or drop its entry if drop. Returns 0 or -ENOSPC.
RT_NOSSP static long own_set(uint64_t dev, uint64_t ino, unsigned uid, unsigned gid, int drop) {
  if (!V) return 0;
  uint64_t ids = uid | (uint64_t)gid << 32;
  long rc = 0;
  lock();
  struct own_ent *e = own_find(dev, ino);
  if (e) {
    if (drop) __atomic_store_n(&e->dev, TOMB, __ATOMIC_RELEASE);
    else __atomic_store_n(&e->ids, ids, __ATOMIC_RELAXED);
  } else if (!drop) {
    rc = -ENOSPC;
    for (uint64_t i = hash(dev, ino), n = 0; n < OWN_N; i++, n++) {
      e = &V->own[i & (OWN_N - 1)];
      uint64_t d = __atomic_load_n(&e->dev, __ATOMIC_RELAXED);
      if (d && d != TOMB) continue;
      __atomic_store_n(&e->ids, ids, __ATOMIC_RELAXED);
      __atomic_store_n(&e->ino, ino, __ATOMIC_RELAXED);
      __atomic_store_n(&e->dev, dev | USED, __ATOMIC_RELEASE);
      rc = 0;
      break;
    }
  }
  unlock();
  return rc;
}

// ---- the view -------------------------------------------------------------------
// The owner the guest sees, given the real one (in place).
RT_NOSSP static void view(uint64_t dev, uint64_t ino, unsigned *uid, unsigned *gid) {
  struct own_ent *e = own_find(dev, ino);
  if (e) {
    uint64_t ids = __atomic_load_n(&e->ids, __ATOMIC_RELAXED);
    *uid = (unsigned)ids;
    *gid = (unsigned)(ids >> 32);
  } else if (*uid == rt_host_uid) {
    *uid = *gid = 0;
  }
}

RT_NOSSP void rt_own_fix_stat(void *p) {
  struct stat *st = p;
  unsigned u = st->st_uid, g = st->st_gid;
  view(st->st_dev, st->st_ino, &u, &g);
  st->st_uid = u;
  st->st_gid = g;
}

// struct statx, by offset (its header clashes with libc's <sys/stat.h>).
#define STX_MASK 0
#define STX_UID 20
#define STX_GID 24
#define STX_INO 32
#define STX_DEV_MAJOR 136
#define STX_DEV_MINOR 140
#define STATX_UID_ 0x8U
#define STATX_GID_ 0x10U

RT_NOSSP void rt_own_fix_statx(void *p) {
  unsigned char *s = p;
  unsigned mask, u, g, maj, min;
  uint64_t ino;
  rt_memcpy(&mask, s + STX_MASK, 4);
  if (!(mask & (STATX_UID_ | STATX_GID_))) return;
  rt_memcpy(&u, s + STX_UID, 4);
  rt_memcpy(&g, s + STX_GID, 4);
  rt_memcpy(&ino, s + STX_INO, 8);
  rt_memcpy(&maj, s + STX_DEV_MAJOR, 4);
  rt_memcpy(&min, s + STX_DEV_MINOR, 4);
  // st_dev's encoding (the kernel's new_encode_dev), the table's key
  uint64_t dev = (min & 0xffu) | ((uint64_t)maj << 8) | ((uint64_t)(min & ~0xffu) << 12);
  view(dev, ino, &u, &g);
  if (mask & STATX_UID_) rt_memcpy(s + STX_UID, &u, 4);
  if (mask & STATX_GID_) rt_memcpy(s + STX_GID, &g, 4);
}

// stat of (dirfd, path, flags) for the calls below: path NULL means dirfd
// itself.
RT_NOSSP static long lstat_(long dirfd, const char *path, long flags, struct stat *st) {
  if (!path) return rt_syscall(__NR_newfstatat, dirfd, (long)"", (long)st, AT_EMPTY_PATH, 0, 0);
  return rt_syscall(__NR_newfstatat, dirfd, (long)path, (long)st, flags, 0, 0);
}

// chown and friends: (dirfd, host path or NULL for dirfd itself, uid, gid,
// AT_* flags). The kernel's rules (chown_ok, chgrp_ok in fs/attr.c), with the
// guest's ids and CAP_CHOWN.
RT_NOSSP long rt_own_chown(long dirfd, const char *path, long uidv, long gidv, long flags) {
  struct stat st;
  long r = lstat_(dirfd, path, flags & (AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH), &st);
  if (r < 0) return r;
  unsigned cu = st.st_uid, cg = st.st_gid;
  view(st.st_dev, st.st_ino, &cu, &cg);
  unsigned uid = (unsigned)uidv, gid = (unsigned)gidv;
  int priv = rt_cred_capable(0 /* CAP_CHOWN */), owner = (unsigned)rt_cred_fsuid() == cu;
  if (uid != (unsigned)-1 && !priv && !(owner && uid == cu)) return -EPERM;
  if (gid != (unsigned)-1 && !priv && !(owner && (gid == cg || rt_cred_in_group(gid)))) return -EPERM;
  unsigned nu = uid == (unsigned)-1 ? cu : uid, ng = gid == (unsigned)-1 ? cg : gid;
  int app = st.st_uid == rt_host_uid;
  int is_default = app ? (nu == 0 && ng == 0) : (nu == st.st_uid && ng == st.st_gid);
  return own_set(st.st_dev, st.st_ino, nu, ng, is_default);
}

// After a guest process created (dirfd, path) (path NULL: the fd dirfd): a
// non-root creator owns it, as with the kernel's fsuid/fsgid.
RT_NOSSP void rt_own_created(long dirfd, const char *path) {
  unsigned u = (unsigned)rt_cred_fsuid(), g = (unsigned)rt_cred_fsgid();
  if (!V || (u == 0 && g == 0)) return;
  struct stat st;
  if (lstat_(dirfd, path, AT_SYMLINK_NOFOLLOW, &st) == 0) own_set(st.st_dev, st.st_ino, u, g, 0);
}

// Whether a create of (dirfd, path) needs rt_own_created afterwards: a
// non-root creator, and the file doesn't exist yet.
RT_NOSSP int rt_own_will_create(long dirfd, const char *path) {
  if (!V || (rt_cred_fsuid() == 0 && rt_cred_fsgid() == 0)) return 0;
  struct stat st;
  return lstat_(dirfd, path, AT_SYMLINK_NOFOLLOW, &st) == -ENOENT;
}

// Before (dirfd, path) loses a name (unlink, rmdir, rename over it): the key to
// drop afterwards if that was its last name, or 0.
RT_NOSSP int rt_own_unlinking(long dirfd, const char *path, uint64_t key[2]) {
  if (!V) return 0;
  struct stat st;
  if (lstat_(dirfd, path, AT_SYMLINK_NOFOLLOW, &st) || !own_find(st.st_dev, st.st_ino)) return 0;
  if (!S_ISDIR(st.st_mode) && st.st_nlink > 1) return 0;
  key[0] = st.st_dev;
  key[1] = st.st_ino;
  return 1;
}
RT_NOSSP void rt_own_unlinked(const uint64_t key[2]) { own_set(key[0], key[1], 0, 0, 1); }

// ---- guest credentials by pid -----------------------------------------------------
// Each process records its euid and egid here when they change (cred.c); a
// peer that never changed them has its nearest recorded ancestor's, or root's.

// From /proc/<pid>/stat ("pid (comm) state ppid ... starttime ..."): the
// state, the parent and the start time (field 22, clock ticks since boot).
// Returns 0 or -1.
RT_NOSSP int rt_proc_stat(long pid, char *state, long *ppid, uint64_t *start) {
  char path[32] = "/proc/", buf[1024], digits[16];
  int n = 6, k = 0;
  for (long v = pid; v; v /= 10) digits[k++] = (char)('0' + v % 10);
  while (k) path[n++] = digits[--k];
  rt_memcpy(path + n, "/stat", 6);
  long fd = rt_syscall(__NR_openat, AT_FDCWD, (long)path, O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return -1;
  long len = rt_syscall(__NR_read, fd, (long)buf, sizeof buf - 1, 0, 0, 0);
  rt_syscall(__NR_close, fd, 0, 0, 0, 0, 0);
  if (len <= 0) return -1;
  buf[len] = 0;
  long i = len;
  while (i > 0 && buf[i - 1] != ')') i--;  // comm may hold anything, even ')'
  if (i == 0 || i + 3 >= len) return -1;
  const char *c = buf + i + 1;  // " S ppid ..."
  uint64_t field[22];
  int f = 4;  // the next field's number, after the state (3)
  while (*c == ' ') c++;
  if (state) *state = *c;
  while (*c && *c != ' ') c++;  // the state
  for (; f <= 22 && *c; f++) {
    while (*c == ' ') c++;
    uint64_t v = 0;
    int neg = *c == '-';
    if (neg) c++;
    while (*c >= '0' && *c <= '9') v = v * 10 + (uint64_t)(*c++ - '0');
    field[f - 1] = neg ? 0 : v;
    while (*c && *c != ' ') c++;
  }
  if (f <= 22) return -1;
  if (ppid) *ppid = (long)field[3];
  if (start) *start = field[21];
  return 0;
}
RT_NOSSP static int proc_stat(long pid, long *ppid, uint64_t *start) { return rt_proc_stat(pid, 0, ppid, start); }

// The VM's pid 1 (intercept.c): init's real pid, recorded when the VM boots
// (host code); 0 in a VM run without init.
void rt_vm_set_init(long pid) {
  if (V) __atomic_store_n(&V->init_pid, (int32_t)pid, __ATOMIC_RELEASE);
}
RT_NOSSP long rt_vm_init_pid(void) { return V ? __atomic_load_n(&V->init_pid, __ATOMIC_ACQUIRE) : 0; }

RT_NOSSP void rt_vm_publish_cred(long pid, unsigned uid, unsigned gid) {
  long ppid;
  uint64_t start;
  if (!V || proc_stat(pid, &ppid, &start)) return;
  for (uint64_t i = hash((uint64_t)pid, 0), n = 0; n < CRED_N; i++, n++) {
    struct cred_ent *e = &V->cred[i & (CRED_N - 1)];
    int32_t cur = __atomic_load_n(&e->pid, __ATOMIC_ACQUIRE);
    // ours, a free slot, or (after a few probes) a dead process's
    if (cur != pid) {
      if (cur && !(n > 8 && rt_syscall(__NR_kill, cur, 0, 0, 0, 0, 0) == -ESRCH)) continue;
      if (!__atomic_compare_exchange_n(&e->pid, &cur, (int32_t)pid, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) continue;
    }
    __atomic_store_n(&e->start, start, __ATOMIC_RELAXED);
    __atomic_store_n(&e->uid, uid, __ATOMIC_RELAXED);
    __atomic_store_n(&e->gid, gid, __ATOMIC_RELEASE);
    return;
  }
}

RT_NOSSP static int cred_find(long pid, uint64_t start, unsigned *uid, unsigned *gid) {
  for (uint64_t i = hash((uint64_t)pid, 0), n = 0; n < CRED_N; i++, n++) {
    struct cred_ent *e = &V->cred[i & (CRED_N - 1)];
    int32_t cur = __atomic_load_n(&e->pid, __ATOMIC_ACQUIRE);
    if (cur == pid) {
      *gid = __atomic_load_n(&e->gid, __ATOMIC_ACQUIRE);
      *uid = __atomic_load_n(&e->uid, __ATOMIC_RELAXED);
      return __atomic_load_n(&e->start, __ATOMIC_RELAXED) == start;
    }
    if (!cur) return 0;
  }
  return 0;
}

RT_NOSSP void rt_vm_peer_cred(long pid, unsigned *uid, unsigned *gid) {
  *uid = *gid = 0;
  if (!V) return;
  for (int depth = 0; depth < 16 && pid > 1; depth++) {
    long ppid;
    uint64_t start;
    if (proc_stat(pid, &ppid, &start)) break;
    if (cred_find(pid, start, uid, gid)) return;
    *uid = *gid = 0;
    pid = ppid;
  }
}

// ---- bind mounts ----------------------------------------------------------------
// The VM's bind mounts: the guest directory (or file) `source` seen at guest
// path `target`, both clean ("/a/b": no "//", "." or ".." components, no
// trailing slash). Writers take the lock; readers don't, and an entry is
// published by its `used` flag.
RT_NOSSP static size_t plen(const char *s) {
  size_t n = 0;
  while (s[n]) n++;
  return n;
}
RT_NOSSP static int peq(const char *a, const char *b) {
  while (*a && *a == *b) a++, b++;
  return *a == *b;
}
RT_NOSSP static void pcopy(char *d, const char *s, size_t n) {
  while (n--) *d++ = *s++;
}

RT_NOSSP long rt_vm_bind(const char *source, const char *target) {
  size_t s = plen(source), t = plen(target);
  if (!V) return -ENOSYS;
  if (s >= MNT_PATH || t >= MNT_PATH) return -ENAMETOOLONG;
  lock();
  struct mnt_ent *e = 0;
  for (int i = 0; i < MNT_N; i++) {  // a mount on the same target replaces it
    struct mnt_ent *c = &V->mnt[i];
    if (__atomic_load_n(&c->used, __ATOMIC_ACQUIRE) ? peq(c->target, target) : !e) e = c;
  }
  if (!e) {
    unlock();
    return -ENOSPC;
  }
  __atomic_store_n(&e->used, 0, __ATOMIC_RELEASE);
  pcopy(e->target, target, t + 1);
  pcopy(e->source, source, s + 1);
  __atomic_store_n(&e->used, 1, __ATOMIC_RELEASE);
  unlock();
  return 0;
}

RT_NOSSP long rt_vm_unbind(const char *target) {
  if (!V) return -EINVAL;
  long r = -EINVAL;
  lock();
  for (int i = 0; i < MNT_N; i++) {
    struct mnt_ent *c = &V->mnt[i];
    if (__atomic_load_n(&c->used, __ATOMIC_ACQUIRE) && peq(c->target, target)) {
      __atomic_store_n(&c->used, 0, __ATOMIC_RELEASE);
      r = 0;
    }
  }
  unlock();
  return r;
}

// The bind mount whose target p (a guest path) is in or at, the deepest one:
// its source copied to src (cap bytes), and the length of p it covers; 0 if
// none.
RT_NOSSP size_t rt_vm_bound(const char *p, char *src, size_t cap) {
  size_t best = 0;
  // Only in a VM: a program run outside one (mos-run without -b or -a, which
  // clears init_pid) sees the tree as it is, not the last boot's mounts.
  if (!V || !rt_vm_init_pid()) return 0;
  for (int i = 0; i < MNT_N; i++) {
    struct mnt_ent *c = &V->mnt[i];
    if (!__atomic_load_n(&c->used, __ATOMIC_ACQUIRE)) continue;
    size_t k = 0;
    while (c->target[k] && c->target[k] == p[k]) k++;
    if (c->target[k] || (p[k] && p[k] != '/') || k <= best) continue;
    size_t s = plen(c->source);
    if (s >= cap) continue;
    pcopy(src, c->source, s + 1);
    best = k;
  }
  return best;
}
