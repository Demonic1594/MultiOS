// The VM's bpf objects (docs/M4.md, step 2b): bpf(2), which apps may not
// call, emulated for what Android 12 does with it. bpfloader reads the
// programs in /system/etc/bpf, creates their maps and pins maps and programs
// in /sys/fs/bpf; netd opens the maps and attaches its programs to the
// cgroup v2 root, and fails to start without them; system_server reads the
// statistics maps. Nothing here runs a program: the VM's packets go through
// the host kernel as the app's own, and no hook of the VM's would call one.
// What matters is the maps: their contents, shared by every process that
// opens them, as the kernel's are.
//
// An object (map or program) is a file in the tree's .mos/bpf/, a header
// and, for a map, its slots; its fd is an open of that file, so fork, exec
// (bpf fds are close-on-exec, as here) and fds passed between processes
// behave as the kernel's do. Every operation maps the file shared, takes the
// header's lock, works on the slots and unmaps. A pin is a file in the VM's
// /sys/fs/bpf (the guest's, emptied at boot like the kernel's bpffs) naming
// the object's file; BPF_OBJ_GET opens what it names. (Not a hard link:
// apps may not make those in their data.) Objects outlive their last fd and
// pin until the VM boots again; the kernel would free them.
//
// Maps: hash (and LRU hash, without eviction), array, and their per-CPU
// kinds; other types are kept as hash maps. Programs: kept (type, attach
// type, name, instructions); attaching one succeeds and does nothing.
//
// Prior art: Starnix (Fuchsia's Linux syscall layer) implements bpf(2) in
// its kernel; bpftime keeps maps in shared memory for several processes, in
// user space, behind an LD_PRELOAD syscall server. Here it is the SIGSYS
// handler, on files, with no program ever run.
//
// Runs inside the SIGSYS handler: freestanding (see rt.h).
#define _GNU_SOURCE
#include "rtlib.h"

#include <errno.h>
#include <linux/bpf.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>

#define RT_PATH_BUF (RT_ROOT_MAX + RT_PATH_MAX)
#define OBJ_MAGIC 0x3146504253534f4dull  // "MOSSBPF1"
#define OBJ_DIR "/.mos/bpf"
#define PIN_DIR "/sys/fs/bpf"
#define PIN_TAG "mos-bpf "
#define DATA_OFF 256
#define MAX_FILE (512ul << 20)
enum { KIND_MAP = 1, KIND_PROG = 2 };
enum { SLOT_EMPTY = 0, SLOT_USED = 1, SLOT_GONE = 2 };

struct obj {
  uint64_t magic;
  uint32_t kind, type;  // map or program type
  uint32_t key_size, value_size, max_entries, flags;
  uint32_t vsize;    // a value as stored and copied: value_size, or 8-aligned per CPU
  uint32_t kstride;  // a key as stored: 8-aligned
  uint32_t slots;    // hash: a power of two, at least twice max_entries; array: max_entries
  uint32_t stride;   // a slot: hash 8 + kstride + vsize; array vsize
  uint32_t count;    // hash: entries
  uint32_t lock;     // the thread holding it, or 0
  uint32_t id;
  uint32_t attach_type, insn_cnt;  // programs
  uint32_t hashed;   // 1: slots are a hash table
  uint64_t size;     // the file's size
  char name[16];     // BPF_OBJ_NAME_LEN
  char file[48];     // its name in OBJ_DIR
};
_Static_assert(sizeof(struct obj) <= DATA_OFF, "header");

RT_INLINE uint64_t round8(uint64_t n) { return (n + 7) & ~7ull; }

// The CPUs the kernel could have, as libbpf counts them for per-CPU values
// (/sys/devices/system/cpu/possible: "0-7").
RT_NOSSP static uint32_t possible_cpus(void) {
  char b[64];
  long fd = rt_open("/sys/devices/system/cpu/possible", O_RDONLY);
  if (fd < 0) return 1;
  long n = rt_read(fd, b, sizeof b - 1);
  rt_close(fd);
  if (n <= 0) return 1;
  b[n] = 0;
  uint32_t last = 0, cur = 0;
  for (long i = 0; i <= n; i++) {
    char c = b[i];
    if (c >= '0' && c <= '9') {
      cur = cur * 10 + (uint32_t)(c - '0');
    } else {
      if (cur > last) last = cur;
      cur = 0;
    }
  }
  return last + 1 > 4096 ? 4096 : last + 1;
}

// ---- objects ------------------------------------------------------------------
RT_NOSSP static long obj_path(const char *file, char *buf, size_t cap) {
  char g[96] = OBJ_DIR "/";
  rt_strlcat(g, file, sizeof g);
  return rt_map_path(g, buf, cap) ? 0 : -ENAMETOOLONG;
}

// A new object's file, sized; its fd (close-on-exec, as bpf fds are).
RT_NOSSP static long obj_create(struct obj *h) {
  char dir[RT_PATH_BUF], p[RT_PATH_BUF];
  if (!rt_map_path(OBJ_DIR, dir, sizeof dir)) return -ENAMETOOLONG;
  SYS(__NR_mkdirat, AT_FDCWD, dir, 0700, 0, 0, 0);
  struct timespec ts;
  SYS(__NR_clock_gettime, CLOCK_MONOTONIC, &ts, 0, 0, 0, 0);
  long tid = SYS(__NR_gettid, 0, 0, 0, 0, 0, 0);
  for (int tries = 0; tries < 8; tries++) {
    // "o" tid "-" nanoseconds (hex), unique enough with O_EXCL to settle it.
    char *f = h->file;
    size_t k = 0;
    f[k++] = h->kind == KIND_MAP ? 'm' : 'p';
    uint64_t parts[2] = {(uint64_t)tid, (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + (uint64_t)tries};
    for (int j = 0; j < 2; j++) {
      if (j) f[k++] = '-';
      char t[20];
      int m = 0;
      uint64_t v = parts[j];
      do t[m++] = "0123456789abcdef"[v & 15], v >>= 4; while (v);
      while (m) f[k++] = t[--m];
    }
    f[k] = 0;
    long r = obj_path(f, p, sizeof p);
    if (r) return r;
    long fd = SYS(__NR_openat, AT_FDCWD, p, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600, 0, 0);
    if (fd == -EEXIST) continue;
    if (fd < 0) return fd;
    // Its id (BPF_OBJ_GET_INFO_BY_FD): the file's inode number, nonzero.
    struct stat st;
    uint64_t ino = SYS(__NR_fstat, fd, &st, 0, 0, 0, 0) == 0 ? (uint64_t)st.st_ino : (uint64_t)tid;
    h->id = (uint32_t)(ino & 0x7fffffff) | 1;
    h->magic = OBJ_MAGIC;
    r = SYS(__NR_ftruncate, fd, h->size, 0, 0, 0, 0);
    if (!r) r = SYS(__NR_pwrite64, fd, h, sizeof *h, 0, 0, 0);
    if (r < 0) {
      rt_close(fd);
      SYS(__NR_unlinkat, AT_FDCWD, p, 0, 0, 0, 0);
      return r;
    }
    return fd;
  }
  return -EEXIST;
}

// fd's object header, if fd is one of ours (of kind, if not 0).
RT_NOSSP static long obj_head(long fd, struct obj *h, uint32_t kind) {
  if (fd < 0) return -EBADF;
  long r = rt_pread(fd, h, sizeof *h, 0);
  if (r == -EBADF) return r;
  if (r != (long)sizeof *h || h->magic != OBJ_MAGIC || (kind && h->kind != kind)) return -EINVAL;
  return 0;
}

// ---- maps -----------------------------------------------------------------------
struct map {
  struct obj *h;
  unsigned char *slot0;
};

RT_NOSSP static void map_lock(struct obj *h) {
  uint32_t self = (uint32_t)SYS(__NR_gettid, 0, 0, 0, 0, 0, 0);
  for (unsigned i = 0;; i++) {
    uint32_t free = 0;
    if (__atomic_compare_exchange_n(&h->lock, &free, self, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
    if (i < 64) continue;
    // A holder that died (killed mid-operation) leaves it taken: take it over.
    uint32_t owner = __atomic_load_n(&h->lock, __ATOMIC_RELAXED);
    if (owner && (i & 63) == 0 && SYS(__NR_kill, owner, 0, 0, 0, 0, 0) == -ESRCH &&
        __atomic_compare_exchange_n(&h->lock, &owner, self, 0, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED))
      return;
    SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
  }
}
RT_NOSSP static void map_unlock(struct obj *h) { __atomic_store_n(&h->lock, 0, __ATOMIC_RELEASE); }

RT_NOSSP static long map_open(long fd, struct map *m) {
  struct obj h;
  long r = obj_head(fd, &h, KIND_MAP);
  if (r) return r;
  if (h.size > MAX_FILE) return -EINVAL;
  long a = rt_mmap(NULL, h.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (rt_is_err(a)) return a;
  m->h = (struct obj *)a;
  m->slot0 = (unsigned char *)a + DATA_OFF;
  map_lock(m->h);
  return 0;
}
RT_NOSSP static void map_close(struct map *m) {
  map_unlock(m->h);
  rt_munmap(m->h, m->h->size);
}

RT_NOSSP static uint64_t key_hash(const unsigned char *k, uint32_t n) {
  uint64_t h = 0xcbf29ce484222325ull;  // FNV-1a
  for (uint32_t i = 0; i < n; i++) h = (h ^ k[i]) * 0x100000001b3ull;
  return h ^ (h >> 31);
}
RT_INLINE unsigned char *slot_at(struct map *m, uint64_t i) { return m->slot0 + i * m->h->stride; }
RT_INLINE unsigned char *slot_key(unsigned char *s) { return s + 8; }
RT_INLINE unsigned char *slot_value(struct map *m, unsigned char *s) { return s + 8 + m->h->kstride; }

// Hash: key's slot (>= 0), or -1 with *free the slot it would take (-1 if none).
RT_NOSSP static long hash_find(struct map *m, const unsigned char *key, long *free) {
  struct obj *h = m->h;
  uint64_t mask = h->slots - 1, i = key_hash(key, h->key_size) & mask;
  *free = -1;
  for (uint32_t n = 0; n < h->slots; n++, i = (i + 1) & mask) {
    unsigned char *s = slot_at(m, i);
    if (s[0] == SLOT_EMPTY) {
      if (*free < 0) *free = (long)i;
      return -1;
    }
    if (s[0] == SLOT_GONE) {
      if (*free < 0) *free = (long)i;
      continue;
    }
    if (rt_memeq(slot_key(s), key, h->key_size)) return (long)i;
  }
  return -1;
}

// Array: key's index, or -1.
RT_INLINE long array_index(struct map *m, const void *key) {
  uint32_t i;
  rt_memcpy(&i, key, sizeof i);
  return i < m->h->max_entries ? (long)i : -1;
}
RT_INLINE unsigned char *array_value(struct map *m, long i) { return m->slot0 + (uint64_t)i * m->h->stride; }

RT_NOSSP static long map_create(const union bpf_attr *at) {
  struct obj h;
  rt_memset(&h, 0, sizeof h);
  h.kind = KIND_MAP;
  h.type = at->map_type;
  h.key_size = at->key_size;
  h.value_size = at->value_size;
  h.max_entries = at->max_entries;
  h.flags = at->map_flags;
  rt_memcpy(h.name, at->map_name, sizeof h.name);
  h.name[sizeof h.name - 1] = 0;
  if (!h.max_entries || !h.value_size || h.value_size > (1u << 20) || h.key_size > 512) return -EINVAL;
  int percpu = h.type == BPF_MAP_TYPE_PERCPU_HASH || h.type == BPF_MAP_TYPE_PERCPU_ARRAY ||
               h.type == BPF_MAP_TYPE_LRU_PERCPU_HASH;
  int array = h.type == BPF_MAP_TYPE_ARRAY || h.type == BPF_MAP_TYPE_PERCPU_ARRAY ||
              h.type == BPF_MAP_TYPE_PROG_ARRAY || h.type == BPF_MAP_TYPE_ARRAY_OF_MAPS;
  if (array && h.key_size != 4) return -EINVAL;
  if (!array && !h.key_size) return -EINVAL;
  h.vsize = (uint32_t)(percpu ? round8(h.value_size) * possible_cpus() : h.value_size);
  h.kstride = (uint32_t)round8(h.key_size);
  if (array) {
    h.slots = h.max_entries;
    h.stride = (uint32_t)round8(h.vsize);
  } else {
    uint64_t s = 16;
    while (s < 2ull * h.max_entries) s <<= 1;
    if (s > (1u << 24)) return -E2BIG;
    h.slots = (uint32_t)s;
    h.stride = (uint32_t)(8 + h.kstride + round8(h.vsize));
    h.hashed = 1;
  }
  h.size = DATA_OFF + (uint64_t)h.slots * h.stride;
  if (h.size > MAX_FILE) return -E2BIG;
  return obj_create(&h);  // a sparse file: slots read as empty (and array values as 0)
}

RT_NOSSP static long map_lookup(const union bpf_attr *at, int and_delete) {
  struct map m;
  long r = map_open((int)at->map_fd, &m);
  if (r) return r;
  const unsigned char *key = (const void *)(uintptr_t)at->key;
  void *value = (void *)(uintptr_t)at->value;
  if (m.h->hashed) {
    long free, i = hash_find(&m, key, &free);
    if (i < 0) {
      r = -ENOENT;
    } else {
      unsigned char *s = slot_at(&m, (uint64_t)i);
      rt_memcpy(value, slot_value(&m, s), m.h->vsize);
      if (and_delete) {
        s[0] = SLOT_GONE;
        m.h->count--;
      }
    }
  } else {
    long i = array_index(&m, key);
    if (i < 0) r = -ENOENT;
    else if (and_delete) r = -EINVAL;
    else rt_memcpy(value, array_value(&m, i), m.h->vsize);
  }
  map_close(&m);
  return r;
}

RT_NOSSP static long map_update(const union bpf_attr *at) {
  uint64_t flags = at->flags & ~(uint64_t)BPF_F_LOCK;
  if (flags > BPF_EXIST) return -EINVAL;
  struct map m;
  long r = map_open((int)at->map_fd, &m);
  if (r) return r;
  const unsigned char *key = (const void *)(uintptr_t)at->key;
  const void *value = (const void *)(uintptr_t)at->value;
  if (m.h->hashed) {
    long free, i = hash_find(&m, key, &free);
    if (i >= 0) {
      if (flags == BPF_NOEXIST) r = -EEXIST;
      else rt_memcpy(slot_value(&m, slot_at(&m, (uint64_t)i)), value, m.h->vsize);
    } else if (flags == BPF_EXIST) {
      r = -ENOENT;
    } else if (m.h->count >= m.h->max_entries || free < 0) {
      r = -E2BIG;
    } else {
      unsigned char *s = slot_at(&m, (uint64_t)free);
      rt_memset(s, 0, m.h->stride);
      rt_memcpy(slot_key(s), key, m.h->key_size);
      rt_memcpy(slot_value(&m, s), value, m.h->vsize);
      s[0] = SLOT_USED;
      m.h->count++;
    }
  } else {
    long i = array_index(&m, key);
    if (i < 0) r = -E2BIG;
    else if (flags == BPF_NOEXIST) r = -EEXIST;  // array entries always exist
    else rt_memcpy(array_value(&m, i), value, m.h->vsize);
  }
  map_close(&m);
  return r;
}

RT_NOSSP static long map_delete(const union bpf_attr *at) {
  struct map m;
  long r = map_open((int)at->map_fd, &m);
  if (r) return r;
  if (m.h->hashed) {
    long free, i = hash_find(&m, (const void *)(uintptr_t)at->key, &free);
    if (i < 0) {
      r = -ENOENT;
    } else {
      slot_at(&m, (uint64_t)i)[0] = SLOT_GONE;
      m.h->count--;
    }
  } else {
    r = -EINVAL;
  }
  map_close(&m);
  return r;
}

// The key after key, in the map's order; with no key, or one not in the map,
// the first (as the kernel's hash maps do).
RT_NOSSP static long map_next_key(const union bpf_attr *at) {
  struct map m;
  long r = map_open((int)at->map_fd, &m);
  if (r) return r;
  const unsigned char *key = (const void *)(uintptr_t)at->key;
  void *next = (void *)(uintptr_t)at->next_key;
  r = -ENOENT;
  if (m.h->hashed) {
    long free, i = key ? hash_find(&m, key, &free) : -1;
    for (uint64_t j = (uint64_t)(i + 1); j < m.h->slots; j++) {
      unsigned char *s = slot_at(&m, j);
      if (s[0] == SLOT_USED) {
        rt_memcpy(next, slot_key(s), m.h->key_size);
        r = 0;
        break;
      }
    }
  } else {
    long i = key ? array_index(&m, key) : -1;
    uint32_t n = (uint32_t)(i + 1);
    if (n < m.h->max_entries) {
      rt_memcpy(next, &n, sizeof n);
      r = 0;
    }
  }
  map_close(&m);
  return r;
}

// ---- programs -------------------------------------------------------------------
RT_NOSSP static long prog_load(const union bpf_attr *at) {
  if (!at->insn_cnt || at->insn_cnt > (1u << 20) || !at->insns) return -EINVAL;
  struct obj h;
  rt_memset(&h, 0, sizeof h);
  h.kind = KIND_PROG;
  h.type = at->prog_type;
  h.attach_type = at->expected_attach_type;
  h.insn_cnt = at->insn_cnt;
  rt_memcpy(h.name, at->prog_name, sizeof h.name);
  h.name[sizeof h.name - 1] = 0;
  uint64_t n = (uint64_t)h.insn_cnt * sizeof(struct bpf_insn);
  h.size = DATA_OFF + n;
  long fd = obj_create(&h);
  if (fd < 0) return fd;
  SYS(__NR_pwrite64, fd, (const void *)(uintptr_t)at->insns, n, DATA_OFF, 0, 0);
  // A verifier's log, if asked for: nothing to say.
  if (at->log_level && at->log_buf && at->log_size) *(char *)(uintptr_t)at->log_buf = 0;
  return fd;
}

// ---- pins -----------------------------------------------------------------------
// The host path of a pin: under the VM's bpffs, or -EPERM as the kernel says
// for a path on another filesystem.
RT_NOSSP static long pin_path(uint64_t guest, char *buf, size_t cap) {
  const char *g = (const char *)(uintptr_t)guest;
  if (!g || g[0] != '/') return -EINVAL;
  static const char dir[] = PIN_DIR "/";
  if (!rt_memeq(g, dir, sizeof dir - 1) || !g[sizeof dir - 1]) return -EPERM;
  return rt_map_path(g, buf, cap) ? 0 : -ENAMETOOLONG;
}

RT_NOSSP static long obj_pin(const union bpf_attr *at) {
  struct obj h;
  long r = obj_head((int)at->bpf_fd, &h, 0);
  if (r) return r;
  char p[RT_PATH_BUF];
  r = pin_path(at->pathname, p, sizeof p);
  if (r) return r;
  long fd = SYS(__NR_openat, AT_FDCWD, p, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600, 0, 0);
  if (fd < 0) return fd;
  char line[sizeof PIN_TAG + sizeof h.file + 1] = PIN_TAG;
  h.file[sizeof h.file - 1] = 0;
  rt_strlcat(line, h.file, sizeof line);
  rt_strlcat(line, "\n", sizeof line);
  r = rt_write(fd, line, rt_strlen(line));
  rt_close(fd);
  if (r < 0) SYS(__NR_unlinkat, AT_FDCWD, p, 0, 0, 0, 0);
  return r < 0 ? r : 0;
}

RT_NOSSP static long obj_get(const union bpf_attr *at) {
  char p[RT_PATH_BUF];
  long r = pin_path(at->pathname, p, sizeof p);
  if (r) return r;
  long fd = SYS(__NR_openat, AT_FDCWD, p, O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return fd;
  char line[sizeof PIN_TAG + 64];
  r = rt_read(fd, line, sizeof line - 1);
  rt_close(fd);
  if (r <= (long)sizeof PIN_TAG - 1 || !rt_memeq(line, PIN_TAG, sizeof PIN_TAG - 1)) return -EINVAL;
  line[r] = 0;
  char *file = line + sizeof PIN_TAG - 1;
  for (char *c = file; *c; c++) {
    if (*c == '\n') *c = 0;
    else if (*c == '/') return -EINVAL;
    if (!*c) break;
  }
  r = obj_path(file, p, sizeof p);
  if (r) return r;
  fd = SYS(__NR_openat, AT_FDCWD, p, O_RDWR | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return fd == -ENOENT ? -EINVAL : fd;
  struct obj h;
  if (obj_head(fd, &h, 0)) {
    rt_close(fd);
    return -EINVAL;
  }
  return fd;
}

// ---- information ----------------------------------------------------------------
RT_NOSSP static long obj_info(union bpf_attr *uat, const union bpf_attr *at) {
  struct obj h;
  long r = obj_head((int)at->info.bpf_fd, &h, 0);
  if (r) return r;
  uint32_t len = at->info.info_len;
  if (h.kind == KIND_MAP) {
    struct bpf_map_info i;
    rt_memset(&i, 0, sizeof i);
    i.type = h.type;
    i.id = h.id;
    i.key_size = h.key_size;
    i.value_size = h.value_size;
    i.max_entries = h.max_entries;
    i.map_flags = h.flags;
    rt_memcpy(i.name, h.name, sizeof i.name);
    if (len > sizeof i) len = sizeof i;
    rt_memcpy((void *)(uintptr_t)at->info.info, &i, len);
  } else {
    struct bpf_prog_info i;
    rt_memset(&i, 0, sizeof i);
    i.type = h.type;
    i.id = h.id;
    i.xlated_prog_len = h.insn_cnt * (uint32_t)sizeof(struct bpf_insn);
    rt_memcpy(i.name, h.name, sizeof i.name);
    if (len > sizeof i) len = sizeof i;
    rt_memcpy((void *)(uintptr_t)at->info.info, &i, len);
  }
  uat->info.info_len = len;
  return 0;
}

RT_NOSSP long rt_bpf(long cmd, long attr, long size) {
  union bpf_attr at;
  rt_memset(&at, 0, sizeof at);
  if (size < 0) return -EINVAL;
  if (!attr) return -EFAULT;
  rt_memcpy(&at, (const void *)attr, (size_t)size < sizeof at ? (size_t)size : sizeof at);
  switch (cmd) {
    case BPF_MAP_CREATE: return map_create(&at);
    case BPF_MAP_LOOKUP_ELEM: return map_lookup(&at, 0);
    case BPF_MAP_UPDATE_ELEM: return map_update(&at);
    case BPF_MAP_DELETE_ELEM: return map_delete(&at);
    case BPF_MAP_GET_NEXT_KEY: return map_next_key(&at);
    case BPF_MAP_LOOKUP_AND_DELETE_ELEM: return map_lookup(&at, 1);
    case BPF_MAP_FREEZE: {
      struct obj h;
      return obj_head((int)at.map_fd, &h, KIND_MAP);
    }
    case BPF_PROG_LOAD: return prog_load(&at);
    case BPF_OBJ_PIN: return obj_pin(&at);
    case BPF_OBJ_GET: return obj_get(&at);
    case BPF_PROG_ATTACH: {  // to a cgroup (netd), a socket map...: kept nowhere, run never
      struct obj h;
      return obj_head((int)at.attach_bpf_fd, &h, KIND_PROG);
    }
    case BPF_PROG_DETACH: return 0;
    case BPF_PROG_QUERY:
      ((union bpf_attr *)attr)->query.prog_cnt = 0;
      return 0;
    case BPF_OBJ_GET_INFO_BY_FD: return obj_info((union bpf_attr *)attr, &at);
    case BPF_PROG_GET_NEXT_ID: case BPF_MAP_GET_NEXT_ID: case BPF_PROG_GET_FD_BY_ID:
    case BPF_MAP_GET_FD_BY_ID:
      return -EPERM;  // CAP_SYS_ADMIN's, which the VM's processes don't reach through ids
    default:
      return -EINVAL;
  }
}
