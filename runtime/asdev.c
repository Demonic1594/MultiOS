// The goldfish address space device (/dev/goldfish_address_space, docs/M3.md):
// memory the Android emulator's guest drivers share with the host, carved
// into blocks by ioctls. In Android 12's emulator image the gralloc HALs
// (goldfish-opengl's allocator3 and mapper3) take the CPU memory of every
// graphics buffer from it: each buffer opens the device once, sets it to
// the host memory allocator (a ping with subdevice type 5), allocates one
// block, tells the host (another ping), and maps the block through the fd
// at the block's offset; the fd travels in the buffer's handle to every
// process that maps the buffer, and the buffer is freed when the last copy
// of that fd is closed (the kernel driver frees an open's blocks when it is
// released). The mapper also allocates one small block at start-up to learn
// the device's physical base.
//
// Here each open of the device is a memfd of its own, so the kernel frees
// it exactly when the driver would, mmap needs nothing from us, and fds
// passed through binder just work. Its first page is the open's device
// state (the subdevice, the blocks). Its blocks are further in (the file is
// sparse), at a place of their own: the memfd's inode number times 1 GB
// (render_proto.h). So a block's physical address names its memfd, as an
// address in the emulator's guest names its memory: the mapper, unlocking a
// buffer the CPU wrote, gives the renderer the block's physical address
// rather than the pixels (rcUpdateColorBufferDMA), and the renderer reads
// them from the process that sent it, which has the block mapped
// (render/mos_render.cpp, docs/M5.md).
//
// The filter traps ioctl() with the device's five commands on any fd; the
// handler checks the fd is one of these memfds (its name, then its magic)
// and lets anything else through untouched.
//
// Runs inside the SIGSYS handler: freestanding (see rt.h).
#define _GNU_SOURCE
#include "rtlib.h"
#include "render_proto.h"

#include <errno.h>
#include <linux/falloc.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>

struct as_allocate { uint64_t size, offset, phys_addr; };
struct as_claim { uint64_t offset, size; };
struct as_ping {
  uint64_t offset, size, metadata;
  uint32_t version, wait_fd, wait_flags, direction;
};

#define AS_ALLOCATE_BLOCK _IOWR('G', 10, struct as_allocate)
#define AS_DEALLOCATE_BLOCK _IOWR('G', 11, uint64_t)
#define AS_PING _IOWR('G', 12, struct as_ping)
#define AS_CLAIM_SHARED _IOWR('G', 13, struct as_claim)
#define AS_UNCLAIM_SHARED _IOWR('G', 14, uint64_t)

const unsigned int rt_as_cmds[RT_AS_NCMDS] = {
    AS_ALLOCATE_BLOCK, AS_DEALLOCATE_BLOCK, AS_PING, AS_CLAIM_SHARED, AS_UNCLAIM_SHARED,
};

// Subdevices (goldfish_address_space.h); the host memory allocator's commands.
enum { SUB_NONE = -1, SUB_HOST_MEMORY_ALLOCATOR = 5 };
enum { HMA_ALLOCATE = 1, HMA_UNALLOCATE = 2 };

#define AS_NAME "goldfish_address_space"
#define AS_LINK "/memfd:" AS_NAME " (deleted)"
#define AS_PAGE 4096ul
#define AS_MAGIC 0x736f6d2d73616467ull  // "gdas-mos"
// Where the blocks are in the guest's "physical" memory: a block's address
// is this plus its offset in the memfd.
#define AS_PHYS_BASE RENDER_AS_PHYS_BASE
#define AS_MAX_BLOCKS 240

struct as_state {  // the memfd's first page
  uint64_t magic;
  int64_t subdevice;
  uint64_t end;  // where the next block goes
  uint64_t limit;  // where this open's blocks must end
  uint32_t lock, nblocks;
  struct { uint64_t offset, size; } block[AS_MAX_BLOCKS];
};
_Static_assert(sizeof(struct as_state) <= AS_PAGE, "the state is one page");

// The renderer reads the blocks a process drew in from its memory
// (render/mos_render.cpp: /proc/PID/mem, process_vm_readv), as a debugger
// would. Where Yama restricts that to a process's ancestors (ptrace_scope 1,
// as on Ubuntu), the process says any process may (the renderer isn't its
// ancestor); the kernel's other checks still apply: the same user, and on
// Android SELinux (an app may ptrace its own processes). Without Yama the
// call fails (EINVAL) and nothing is needed. Not inherited across fork: each
// process that opens the device, or the pipe to the renderer, says it.
#define PR_SET_PTRACER 0x59616d61
#define PR_SET_PTRACER_ANY (-1L)
RT_NOSSP void rt_let_renderer_read(void) {
  rt_prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY, 0, 0, 0);
}

// open(): a fresh memfd holding a fresh device state.
RT_NOSSP long rt_as_open(long flags) {
  long fd = SYS(__NR_memfd_create, AS_NAME, (flags & O_CLOEXEC) ? 1 /* MFD_CLOEXEC */ : 0, 0, 0, 0, 0);
  if (fd < 0) return fd;
  rt_let_renderer_read();
  struct as_state init;
  rt_memset(&init, 0, sizeof init);
  init.magic = AS_MAGIC;
  init.subdevice = SUB_NONE;
  // Its blocks' place (render_proto.h); right after the state if the file
  // can't be that long (then the renderer can't find them).
  struct stat st;
  uint64_t base = 0;
  if (SYS(__NR_fstat, fd, &st, 0, 0, 0, 0) == 0)
    base = (uint64_t)(uint32_t)st.st_ino << RENDER_AS_OPEN_SHIFT;
  long r = base ? SYS(__NR_ftruncate, fd, base, 0, 0, 0, 0) : -1;
  if (r < 0) {
    base = AS_PAGE;
    r = SYS(__NR_ftruncate, fd, AS_PAGE, 0, 0, 0, 0);
  }
  init.end = base;
  init.limit = (base == AS_PAGE ? 0 : base) + (1ull << RENDER_AS_OPEN_SHIFT);
  if (r >= 0) r = SYS(__NR_pwrite64, fd, &init, sizeof init, 0, 0, 0);
  if (r < 0) {
    rt_close(fd);
    return r;
  }
  return fd;
}

// Whether fd is one of ours: a memfd by our name, with our magic.
RT_NOSSP static int is_as_fd(long fd) {
  char path[32] = "/proc/self/fd/", num[12], link[64];
  int n = 0;
  unsigned long v = (unsigned long)fd;
  do num[n++] = (char)('0' + v % 10), v /= 10; while (v);
  size_t k = rt_strlen(path);
  while (n) path[k++] = num[--n];
  path[k] = 0;
  long len = SYS(__NR_readlinkat, AT_FDCWD, path, link, sizeof link, 0, 0);
  if (len != (long)sizeof AS_LINK - 1 || !rt_memeq(link, AS_LINK, sizeof AS_LINK - 1)) return 0;
  uint64_t magic = 0;
  return rt_pread(fd, &magic, sizeof magic, 0) == sizeof magic && magic == AS_MAGIC;
}

RT_NOSSP static void lock(struct as_state *s) {
  while (__atomic_exchange_n(&s->lock, 1, __ATOMIC_ACQUIRE)) SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
}
RT_NOSSP static void unlock(struct as_state *s) { __atomic_store_n(&s->lock, 0, __ATOMIC_RELEASE); }

RT_NOSSP static long allocate(long fd, struct as_state *s, struct as_allocate *req) {
  uint64_t size = (req->size + AS_PAGE - 1) & ~(uint64_t)(AS_PAGE - 1);
  if (!size || size < req->size) return -EINVAL;
  if (s->nblocks == AS_MAX_BLOCKS) return -ENOMEM;
  uint64_t off = s->end;
  if (size > s->limit - off) return -ENOMEM;
  long r = SYS(__NR_ftruncate, fd, off + size, 0, 0, 0, 0);
  if (r < 0) return r;
  s->end = off + size;
  s->block[s->nblocks].offset = off;
  s->block[s->nblocks].size = size;
  s->nblocks++;
  req->offset = off;
  req->size = size;
  req->phys_addr = AS_PHYS_BASE + off;
  return 0;
}

RT_NOSSP static long deallocate(long fd, struct as_state *s, uint64_t off) {
  for (uint32_t i = 0; i < s->nblocks; i++) {
    if (s->block[i].offset != off) continue;
    // Its pages go back now; the offsets are not reused (an fd holds a block or two).
    SYS(__NR_fallocate, fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, off, s->block[i].size, 0, 0);
    s->block[i] = s->block[--s->nblocks];
    return 0;
  }
  return -EINVAL;
}

// The host's half: what the emulator's address space device answers.
RT_NOSSP static long ping(struct as_state *s, struct as_ping *req) {
  if (s->subdevice == SUB_NONE) {  // the first ping picks the subdevice
    if ((int64_t)req->metadata != SUB_HOST_MEMORY_ALLOCATOR) return -ENODEV;
    s->subdevice = SUB_HOST_MEMORY_ALLOCATOR;
    req->metadata = 0;
    return 0;
  }
  // The host memory allocator: the block is already the guest's memory.
  req->metadata = (req->metadata == HMA_ALLOCATE || req->metadata == HMA_UNALLOCATE) ? 0 : (uint64_t)-EINVAL;
  return 0;
}

// A stat result for fd: one of ours says size 0, as the device does (it is
// a character device there). The memfd's own size, past its blocks' place,
// is more than 2 GB, and libcutils aborts on a memfd that big when libbinder,
// sending a buffer's handle, asks the size of each fd it owns
// (ashmem_get_size_region, with sys.use_memfd). Only that big a file can be
// ours, so the size picks the files worth a look.
#define STX_SIZE 40  // struct statx, by offset (see owner.c)
#define STX_BLOCKS 48
RT_NOSSP void rt_as_fix_stat(long fd, void *st, int statx) {
  uint64_t size, zero = 0;
  if (statx) rt_memcpy(&size, (char *)st + STX_SIZE, 8);
  else size = (uint64_t)((struct stat *)st)->st_size;
  if (fd < 0 || size < (1ull << RENDER_AS_OPEN_SHIFT) || !is_as_fd(fd)) return;
  if (statx) {
    rt_memcpy((char *)st + STX_SIZE, &zero, 8);
    rt_memcpy((char *)st + STX_BLOCKS, &zero, 8);
  } else {
    ((struct stat *)st)->st_size = 0;
    ((struct stat *)st)->st_blocks = 0;
  }
}

// ioctl() with one of rt_as_cmds; -ENOSYS if fd isn't ours (let it through).
RT_NOSSP long rt_as_ioctl(long fd, unsigned long cmd, long arg) {
  int known = 0;
  for (int i = 0; i < RT_AS_NCMDS; i++) known |= (unsigned int)cmd == rt_as_cmds[i];
  if (!known || !is_as_fd(fd)) return -ENOSYS;
  long m = rt_mmap(0, AS_PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (rt_is_err(m)) return m;
  struct as_state *s = (struct as_state *)m;
  long r;
  lock(s);
  switch ((unsigned int)cmd) {
    case AS_ALLOCATE_BLOCK:
      r = allocate(fd, s, (struct as_allocate *)arg);
      break;
    case AS_DEALLOCATE_BLOCK:
      r = deallocate(fd, s, *(const uint64_t *)arg);
      break;
    case AS_PING:
      r = ping(s, (struct as_ping *)arg);
      break;
    default:  // shared slots: only for hosts that offer them (ours doesn't)
      r = -EINVAL;
  }
  unlock(s);
  rt_munmap(s, AS_PAGE);
  return r;
}
