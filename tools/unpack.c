// mos-unpack: a guest tree from Google's emulator system image, on the phone.
//
//   mos-unpack SOURCE DEST
//
// SOURCE is the SDK's system image zip (sys-img/android/<abi>-31_rNN.zip) or
// the system.img in it; DEST, which must not exist yet, becomes the guest
// root. It makes what tools/mkguest.py's staging step makes with debugfs on
// a PC: the image's system, system_ext, product and vendor partitions (a GPT
// disk with a dynamic-partitions `super`, a raw `super`, or a raw ext4
// partition), the APEXes flattened into /apex/<name> with the
// apex-info-list.xml apexd would write, absolute symlinks made relative, and
// owner-writable modes. The VM's configuration (mkguest's later steps) is not
// here: it comes as an overlay that mkguest writes (--overlay), and CI checks
// this tree with the overlay on top against mkguest's (ci/guest.sh).
//
// A read-only reader for what Android's ext4 images use: extents and block
// maps, linear and hashed directories (read linearly), fast and slow
// symlinks; no inline data. The zip side reads zip64 and inflates with zlib.
// The partitions are read in place in the image; only a deflated member
// (system.img, a compressed APEX) is written out first, with its zero blocks
// left as holes.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <zlib.h>

#define SECTOR 512
#define LP_GEOMETRY_MAGIC 0x616C4467u
#define LP_HEADER_MAGIC 0x414C5030u
#define EXT4_MAGIC 0xEF53
#define EXT4_EXTENTS_FL 0x80000u
#define EXT4_INLINE_DATA_FL 0x10000000u
#define CHUNK (1u << 20)

static const char *const PARTITIONS[] = {"system", "system_ext", "product", "vendor"};
static const char *const HOST_ONLY[] = {"/proc", "/sys", "/dev"};  // symlinks into these keep pointing at the host

static void die(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  fputs("mos-unpack: ", stderr);
  vfprintf(stderr, fmt, ap);
  fputc('\n', stderr);
  va_end(ap);
  exit(1);
}

static uint16_t le16(const void *p) {
  uint16_t v;
  memcpy(&v, p, 2);
  return v;
}
static uint32_t le32(const void *p) {
  uint32_t v;
  memcpy(&v, p, 4);
  return v;
}
static uint64_t le64(const void *p) {
  uint64_t v;
  memcpy(&v, p, 8);
  return v;
}

// A path into buf (PATH_MAX bytes), or die if it doesn't fit.
static char *pathf(char *buf, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(buf, PATH_MAX, fmt, ap);
  va_end(ap);
  if (n < 0 || n >= PATH_MAX) die("path too long");
  return buf;
}

static void *xmalloc(size_t n) {
  void *p = malloc(n ? n : 1);
  if (!p) die("out of memory (%zu bytes)", n);
  return p;
}

// n bytes at off, or die (past the end of the file reads as zeros).
static void rd(int fd, uint64_t off, void *buf, size_t n) {
  char *b = buf;
  while (n) {
    ssize_t r = pread(fd, b, n, (off_t)off);
    if (r < 0) {
      if (errno == EINTR) continue;
      die("read at %llu: %s", (unsigned long long)off, strerror(errno));
    }
    if (r == 0) {
      memset(b, 0, n);
      return;
    }
    b += r;
    off += (uint64_t)r;
    n -= (size_t)r;
  }
}

static void wr(int fd, uint64_t off, const void *buf, size_t n) {
  const char *b = buf;
  while (n) {
    ssize_t r = pwrite(fd, b, n, (off_t)off);
    if (r < 0) {
      if (errno == EINTR) continue;
      die("write: %s", strerror(errno));
    }
    b += r;
    off += (uint64_t)r;
    n -= (size_t)r;
  }
}

static int all_zero(const unsigned char *p, size_t n) {
  for (size_t i = 0; i < n; i++)
    if (p[i]) return 0;
  return 1;
}

// ---- volumes: a partition as runs of the image ---------------------------------
// LP partitions are lists of linear runs (or zeros) in `super`; the others
// are one run.
#define MAX_RUNS 64
struct run {
  uint64_t len, src;
  int zero;
};
struct vol {
  int fd, n;
  struct run r[MAX_RUNS];
};

static void vol_read(const struct vol *v, uint64_t off, void *buf, size_t len) {
  char *b = buf;
  uint64_t at = 0;
  int i = 0;
  while (len) {
    while (i < v->n && off >= at + v->r[i].len) at += v->r[i++].len;
    if (i == v->n) {
      memset(b, 0, len);
      return;
    }
    uint64_t in = off - at, k = v->r[i].len - in;
    if (k > len) k = len;
    if (v->r[i].zero) memset(b, 0, k);
    else rd(v->fd, v->r[i].src + in, b, k);
    b += k;
    off += k;
    len -= k;
  }
}

static uint64_t vol_size(const struct vol *v) {
  uint64_t s = 0;
  for (int i = 0; i < v->n; i++) s += v->r[i].len;
  return s;
}

static void vol_one(struct vol *v, int fd, uint64_t off, uint64_t len) {
  v->fd = fd;
  v->n = 1;
  v->r[0] = (struct run){len, off, 0};
}

static int is_ext4(const struct vol *v) {
  unsigned char m[2];
  vol_read(v, 1080, m, 2);
  return le16(m) == EXT4_MAGIC;
}

// ---- zip ------------------------------------------------------------------------
struct zent {
  uint64_t csize, usize, data;  // data: the member's bytes in the file
  uint32_t crc;
  int method;
};

// The member whose name is `name`, or ends in "/" + `name` when suffix; 0 if
// found. The zip is the bytes [base, base + size) of fd.
static int zip_find(int fd, uint64_t base, uint64_t size, const char *name, int suffix, struct zent *e) {
  unsigned char tail[65557];
  uint64_t tn = size < sizeof tail ? size : sizeof tail;
  rd(fd, base + size - tn, tail, tn);
  int64_t eocd = -1;
  for (int64_t i = (int64_t)tn - 22; i >= 0; i--)
    if (le32(tail + i) == 0x06054b50u) {
      eocd = i;
      break;
    }
  if (eocd < 0) return -1;
  uint64_t n = le16(tail + eocd + 10), cd_size = le32(tail + eocd + 12), cd_off = le32(tail + eocd + 16);
  if ((n == 0xFFFF || cd_size == 0xFFFFFFFFu || cd_off == 0xFFFFFFFFu) && eocd >= 20 &&
      le32(tail + eocd - 20) == 0x07064b50u) {  // zip64
    unsigned char z[56];
    rd(fd, base + le64(tail + eocd - 20 + 8), z, sizeof z);
    if (le32(z) != 0x06064b50u) return -1;
    n = le64(z + 32);
    cd_size = le64(z + 40);
    cd_off = le64(z + 48);
  }
  if (cd_off + cd_size > size) return -1;
  unsigned char *cd = xmalloc(cd_size);
  rd(fd, base + cd_off, cd, cd_size);
  size_t want = strlen(name);
  int found = -1;
  for (uint64_t i = 0, o = 0; i < n && o + 46 <= cd_size; i++) {
    const unsigned char *c = cd + o;
    if (le32(c) != 0x02014b50u) break;
    size_t nl = le16(c + 28), xl = le16(c + 30), cl = le16(c + 32);
    if (o + 46 + nl + xl > cd_size) break;
    const char *nm = (const char *)c + 46;
    int match = nl == want ? !memcmp(nm, name, want)
                           : suffix && nl > want && nm[nl - want - 1] == '/' && !memcmp(nm + nl - want, name, want);
    if (match) {
      e->method = le16(c + 10);
      e->crc = le32(c + 16);
      e->csize = le32(c + 20);
      e->usize = le32(c + 24);
      uint64_t loff = le32(c + 42);
      for (const unsigned char *x = c + 46 + nl, *end = x + xl; x + 4 <= end;) {  // zip64 sizes and offset
        unsigned id = le16(x), len = le16(x + 2);
        const unsigned char *v = x + 4;
        if (id == 1) {
          if (e->usize == 0xFFFFFFFFu && v + 8 <= x + 4 + len) e->usize = le64(v), v += 8;
          if (e->csize == 0xFFFFFFFFu && v + 8 <= x + 4 + len) e->csize = le64(v), v += 8;
          if (loff == 0xFFFFFFFFu && v + 8 <= x + 4 + len) loff = le64(v);
        }
        x += 4 + len;
      }
      unsigned char lh[30];
      rd(fd, base + loff, lh, sizeof lh);
      if (le32(lh) != 0x04034b50u) break;
      e->data = base + loff + 30 + le16(lh + 26) + le16(lh + 28);
      found = e->data + e->csize <= base + size ? 0 : -1;
      break;
    }
    o += 46 + nl + xl + cl;
  }
  free(cd);
  return found;
}

// Write a member (stored or deflated) to out from offset 0, zero blocks as
// holes; checks its CRC.
static void zip_extract(int fd, const struct zent *e, int out, const char *what) {
  unsigned char *in = xmalloc(CHUNK), *ob = xmalloc(CHUNK);
  z_stream z;
  memset(&z, 0, sizeof z);
  if (e->method == 8 && inflateInit2(&z, -MAX_WBITS) != Z_OK) die("%s: inflateInit2", what);
  if (e->method != 0 && e->method != 8) die("%s: compression method %d", what, e->method);
  uint64_t got = 0, pos = 0;
  uLong crc = crc32(0, Z_NULL, 0);
  int done = 0;
  while (!done) {
    size_t n = 0;
    if (e->method == 0) {
      n = e->usize - pos < CHUNK ? (size_t)(e->usize - pos) : CHUNK;
      rd(fd, e->data + pos, ob, n);
      done = pos + n == e->usize;
    } else {
      if (z.avail_in == 0 && got < e->csize) {
        size_t k = e->csize - got < CHUNK ? (size_t)(e->csize - got) : CHUNK;
        rd(fd, e->data + got, in, k);
        got += k;
        z.next_in = in;
        z.avail_in = (uInt)k;
      }
      z.next_out = ob;
      z.avail_out = CHUNK;
      int r = inflate(&z, Z_NO_FLUSH);
      if (r != Z_OK && r != Z_STREAM_END) die("%s: corrupt deflate data (%d)", what, r);
      n = CHUNK - z.avail_out;
      done = r == Z_STREAM_END;
      if (!n && !done && z.avail_in == 0 && got == e->csize) die("%s: truncated", what);
    }
    crc = crc32(crc, ob, (uInt)n);
    for (size_t i = 0; i < n; i += 4096) {
      size_t k = n - i < 4096 ? n - i : 4096;
      if (!all_zero(ob + i, k)) wr(out, pos + i, ob + i, k);
    }
    pos += n;
  }
  if (e->method == 8) inflateEnd(&z);
  if (pos != e->usize || crc != e->crc) die("%s: size or CRC mismatch", what);
  if (ftruncate(out, (off_t)pos)) die("%s: ftruncate: %s", what, strerror(errno));
  free(in);
  free(ob);
}

// A small member, whole, in memory (*len set).
static unsigned char *zip_read(int fd, const struct zent *e, size_t *len, const char *tmp) {
  if (e->usize > (64u << 20)) die("%s: too large", tmp);
  int t = open(tmp, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (t < 0) die("%s: %s", tmp, strerror(errno));
  zip_extract(fd, e, t, tmp);
  unsigned char *b = xmalloc(e->usize);
  rd(t, 0, b, e->usize);
  close(t);
  unlink(tmp);
  *len = e->usize;
  return b;
}

// ---- ext4 -----------------------------------------------------------------------
struct fs {
  const struct vol *v;
  uint32_t bs, ipg, isz, ngroups;
  uint64_t *itab;  // each group's inode table, in blocks
};
struct inode {
  uint16_t mode;
  uint32_t flags, atime, mtime;
  uint64_t size;
  unsigned char block[60];
};

static void fs_open(struct fs *fs, const struct vol *v, const char *what) {
  unsigned char s[1024];
  vol_read(v, 1024, s, sizeof s);
  if (le16(s + 56) != EXT4_MAGIC) die("%s: not ext4", what);
  fs->v = v;
  fs->bs = 1024u << le32(s + 24);
  fs->ipg = le32(s + 40);
  fs->isz = le32(s + 76) ? le16(s + 88) : 128;  // rev 0: 128-byte inodes
  uint32_t incompat = le32(s + 96), first = le32(s + 20), bpg = le32(s + 32);
  uint64_t blocks = le32(s + 4) | ((incompat & 0x80) ? (uint64_t)le32(s + 0x150) << 32 : 0);
  uint32_t desc = (incompat & 0x80) ? le16(s + 254) : 32;  // INCOMPAT_64BIT
  if (incompat & 0x8000) die("%s: inline data is not supported", what);
  if (incompat & 0x10) die("%s: meta_bg is not supported", what);
  if (!fs->ipg || !bpg || desc < 32 || fs->isz < 128) die("%s: bad superblock", what);
  fs->ngroups = (uint32_t)((blocks - first + bpg - 1) / bpg);
  unsigned char *gd = xmalloc((size_t)fs->ngroups * desc);
  vol_read(v, (uint64_t)(first + 1) * fs->bs, gd, (size_t)fs->ngroups * desc);
  fs->itab = xmalloc(fs->ngroups * sizeof *fs->itab);
  for (uint32_t g = 0; g < fs->ngroups; g++) {
    const unsigned char *d = gd + (size_t)g * desc;
    fs->itab[g] = le32(d + 8) | (desc >= 64 ? (uint64_t)le32(d + 0x28) << 32 : 0);
  }
  free(gd);
}

static void fs_close(struct fs *fs) { free(fs->itab); }

static void get_inode(const struct fs *fs, uint32_t ino, struct inode *in) {
  unsigned char b[160];
  if (!ino || ino > fs->ngroups * fs->ipg) die("bad inode number %u", ino);
  uint32_t g = (ino - 1) / fs->ipg, i = (ino - 1) % fs->ipg;
  vol_read(fs->v, fs->itab[g] * fs->bs + (uint64_t)i * fs->isz, b, sizeof b);
  in->mode = le16(b);
  in->size = le32(b + 4) | (uint64_t)le32(b + 108) << 32;
  in->atime = le32(b + 8);
  in->mtime = le32(b + 16);
  in->flags = le32(b + 32);
  memcpy(in->block, b + 40, 60);
  if (in->flags & EXT4_INLINE_DATA_FL) die("inode %u: inline data is not supported", ino);
}

// Each mapped run of a file: logical block, physical block, length (blocks);
// unwritten extents read as zeros and are left out.
typedef void (*run_fn)(void *ctx, uint64_t lblk, uint64_t pblk, uint64_t n);

static void walk_extents(const struct fs *fs, const unsigned char *node, size_t cap, int depth, run_fn fn, void *ctx) {
  if (le16(node) != 0xF30A || depth > 5) die("bad extent tree");
  unsigned n = le16(node + 2), d = le16(node + 6);
  if (12 + (size_t)n * 12 > cap) die("bad extent node");
  unsigned char *blk = d ? xmalloc(fs->bs) : 0;
  for (unsigned i = 0; i < n; i++) {
    const unsigned char *e = node + 12 + 12 * i;
    if (d == 0) {
      unsigned len = le16(e + 4);
      if (len > 32768) continue;  // unwritten
      fn(ctx, le32(e), (uint64_t)le16(e + 6) << 32 | le32(e + 8), len);
    } else {
      vol_read(fs->v, ((uint64_t)le16(e + 8) << 32 | le32(e + 4)) * fs->bs, blk, fs->bs);
      walk_extents(fs, blk, fs->bs, depth + 1, fn, ctx);
    }
  }
  free(blk);
}

// Block maps: 12 direct blocks, then single, double and triple indirect.
static void walk_ind(const struct fs *fs, uint32_t b, int level, uint64_t *lblk, uint64_t nblk, run_fn fn, void *ctx) {
  uint64_t per = fs->bs / 4, span = 1;
  for (int i = 0; i < level; i++) span *= per;
  if (*lblk >= nblk) return;
  if (!b) {
    *lblk += span;
    return;
  }
  if (level == 0) {
    fn(ctx, *lblk, b, 1);
    (*lblk)++;
    return;
  }
  unsigned char *blk = xmalloc(fs->bs);
  vol_read(fs->v, (uint64_t)b * fs->bs, blk, fs->bs);
  for (uint64_t i = 0; i < per && *lblk < nblk; i++) walk_ind(fs, le32(blk + 4 * i), level - 1, lblk, nblk, fn, ctx);
  free(blk);
}

static void walk(const struct fs *fs, const struct inode *in, run_fn fn, void *ctx) {
  if (in->flags & EXT4_EXTENTS_FL) {
    walk_extents(fs, in->block, sizeof in->block, 0, fn, ctx);
    return;
  }
  uint64_t nblk = (in->size + fs->bs - 1) / fs->bs, lblk = 0;
  for (int i = 0; i < 12; i++) walk_ind(fs, le32(in->block + 4 * i), 0, &lblk, nblk, fn, ctx);
  for (int level = 1; level <= 3; level++) walk_ind(fs, le32(in->block + 48 + 4 * (level - 1)), level, &lblk, nblk, fn, ctx);
}

// A file's bytes into memory (directories, slow symlinks).
struct to_mem {
  const struct fs *fs;
  unsigned char *buf;
  uint64_t size;
};
static void mem_run(void *c, uint64_t lblk, uint64_t pblk, uint64_t n) {
  struct to_mem *m = c;
  uint64_t off = lblk * m->fs->bs, len = n * m->fs->bs;
  if (off >= m->size) return;
  if (off + len > m->size) len = m->size - off;
  vol_read(m->fs->v, pblk * m->fs->bs, m->buf + off, len);
}
static unsigned char *read_all(const struct fs *fs, const struct inode *in) {
  if (in->size > (256u << 20)) die("directory or link too large");
  struct to_mem m = {fs, xmalloc(in->size + 1), in->size};
  memset(m.buf, 0, in->size + 1);
  walk(fs, in, mem_run, &m);
  return m.buf;
}

// A file's bytes into fd (holes stay holes).
struct to_fd {
  const struct fs *fs;
  int fd;
  uint64_t size;
  unsigned char *buf;
};
static void fd_run(void *c, uint64_t lblk, uint64_t pblk, uint64_t n) {
  struct to_fd *t = c;
  uint64_t off = lblk * t->fs->bs, len = n * t->fs->bs;
  if (off >= t->size) return;
  if (off + len > t->size) len = t->size - off;
  for (uint64_t done = 0; done < len;) {
    size_t k = len - done < CHUNK ? (size_t)(len - done) : CHUNK;
    vol_read(t->fs->v, pblk * t->fs->bs + done, t->buf, k);
    wr(t->fd, off + done, t->buf, k);
    done += k;
  }
}

static void set_times(const char *path, const struct inode *in, int dirfd_flags) {
  struct timespec ts[2] = {{(time_t)in->atime, 0}, {(time_t)in->mtime, 0}};
  utimensat(AT_FDCWD, path, ts, dirfd_flags);
}

static long n_files, n_dirs, n_links;

static void dump_inode(const struct fs *fs, uint32_t ino, const char *path);

static void dump_dir_entries(const struct fs *fs, const struct inode *dir, const char *path, int top) {
  unsigned char *d = read_all(fs, dir);
  char child[PATH_MAX];
  for (uint64_t blk = 0; blk < dir->size; blk += fs->bs) {
    uint64_t end = blk + fs->bs < dir->size ? blk + fs->bs : dir->size;
    for (uint64_t o = blk; o + 8 <= end;) {
      const unsigned char *e = d + o;
      uint32_t ino = le32(e);
      unsigned rec = le16(e + 4), nl = e[6];
      if (rec < 8 || o + rec > end) break;
      o += rec;
      if (!ino || nl == 0 || 8 + nl > rec) continue;
      const char *nm = (const char *)e + 8;
      if ((nl == 1 && nm[0] == '.') || (nl == 2 && nm[0] == '.' && nm[1] == '.')) continue;
      if (top && nl == 10 && !memcmp(nm, "lost+found", 10)) continue;
      pathf(child, "%s/%.*s", path, (int)nl, nm);
      if (top) {  // mkguest's rdump_root: an empty directory gives way; anything else stays
        struct stat st;
        if (!lstat(child, &st)) {
          if (!S_ISDIR(st.st_mode) || rmdir(child)) continue;
        }
      }
      dump_inode(fs, ino, child);
    }
  }
  free(d);
}

static void dump_inode(const struct fs *fs, uint32_t ino, const char *path) {
  struct inode in;
  get_inode(fs, ino, &in);
  mode_t perm = in.mode & 07777;
  switch (in.mode & 0xF000) {
    case 0x4000:  // directory
      if (mkdir(path, 0700) && errno != EEXIST) die("%s: %s", path, strerror(errno));
      dump_dir_entries(fs, &in, path, 0);
      chmod(path, perm | 0700);
      set_times(path, &in, 0);
      n_dirs++;
      break;
    case 0x8000: {  // regular file
      int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      if (fd < 0) die("%s: %s", path, strerror(errno));
      struct to_fd t = {fs, fd, in.size, xmalloc(CHUNK)};
      walk(fs, &in, fd_run, &t);
      free(t.buf);
      if (ftruncate(fd, (off_t)in.size)) die("%s: %s", path, strerror(errno));
      fchmod(fd, perm | 0600);
      close(fd);
      set_times(path, &in, 0);
      n_files++;
      break;
    }
    case 0xA000: {  // symlink: fast (in the inode) or slow (in a block)
      char *target;
      int fast = !(in.flags & EXT4_EXTENTS_FL) && in.size < sizeof in.block;
      if (fast) {
        target = xmalloc(in.size + 1);
        memcpy(target, in.block, in.size);
        target[in.size] = 0;
      } else {
        target = (char *)read_all(fs, &in);
      }
      if (symlink(target, path)) die("%s: %s", path, strerror(errno));
      free(target);
      n_links++;
      break;
    }
    default:  // devices, fifos, sockets: debugfs's rdump leaves them out too
      break;
  }
}

// The partition's root directory into dest, as mkguest's rdump_root.
static void dump_root(const struct vol *v, const char *dest, const char *what) {
  struct fs fs;
  struct inode root;
  fs_open(&fs, v, what);
  get_inode(&fs, 2, &root);
  if (mkdir(dest, 0777) && errno != EEXIST) die("%s: %s", dest, strerror(errno));
  dump_dir_entries(&fs, &root, dest, 1);
  fs_close(&fs);
}

// ---- the image's partitions ---------------------------------------------------
struct part {
  char name[40];
  struct vol v;
};

static int gpt_parts(int fd, struct part *out, int max) {
  unsigned char h[92];
  rd(fd, 512, h, sizeof h);
  if (memcmp(h, "EFI PART", 8)) return -1;
  uint64_t lba = le64(h + 72);
  uint32_t count = le32(h + 80), size = le32(h + 84);
  if (size < 128 || size > 4096) return -1;
  unsigned char *e = xmalloc(size);
  int n = 0;
  for (uint32_t i = 0; i < count && n < max; i++) {
    rd(fd, lba * SECTOR + (uint64_t)i * size, e, size);
    uint64_t first = le64(e + 32), last = le64(e + 40);
    if (!first) continue;
    struct part *p = &out[n++];
    for (int k = 0; k < 36 && k < (int)sizeof p->name - 1; k++) p->name[k] = (char)e[56 + 2 * k];  // UTF-16LE, ASCII names
    p->name[sizeof p->name - 1] = 0;
    vol_one(&p->v, fd, first * SECTOR, (last - first + 1) * SECTOR);
  }
  free(e);
  return n;
}

// The logical partitions of a dynamic-partitions `super` at byte offset base.
static int lp_parts(int fd, uint64_t base, struct part *out, int max) {
  unsigned char g[4], h[256];
  rd(fd, base + 4096, g, 4);
  if (le32(g) != LP_GEOMETRY_MAGIC) return -1;
  rd(fd, base + 3 * 4096, h, sizeof h);  // reserved 4 KiB + two geometry copies
  if (le32(h) != LP_HEADER_MAGIC) die("super: bad metadata header");
  uint32_t header_size = le32(h + 8);
  const unsigned char *t = h + 4 + 2 + 2 + 4 + 32 + 4 + 32;  // partitions, extents: offset, count, entry size
  uint32_t p_off = le32(t), p_n = le32(t + 4), p_sz = le32(t + 8);
  uint32_t e_off = le32(t + 12), e_n = le32(t + 16), e_sz = le32(t + 20);
  size_t tl = p_off + (size_t)p_n * p_sz > e_off + (size_t)e_n * e_sz ? p_off + (size_t)p_n * p_sz : e_off + (size_t)e_n * e_sz;
  if (tl > (16u << 20)) die("super: bad metadata tables");
  unsigned char *tab = xmalloc(tl);
  rd(fd, base + 3 * 4096 + header_size, tab, tl);
  int n = 0;
  for (uint32_t i = 0; i < p_n && n < max; i++) {
    const unsigned char *p = tab + p_off + (size_t)i * p_sz;
    struct part *o = &out[n++];
    memcpy(o->name, p, 36);
    o->name[36] = 0;
    uint32_t first = le32(p + 40), cnt = le32(p + 44);
    o->v.fd = fd;
    o->v.n = 0;
    for (uint32_t k = first; k < first + cnt && k < e_n; k++) {
      const unsigned char *x = tab + e_off + (size_t)k * e_sz;  // num_sectors, target_type (0 linear, 1 zero), target_data, source
      if (o->v.n == MAX_RUNS) die("super: %s has too many extents", o->name);
      o->v.r[o->v.n++] = (struct run){le64(x) * SECTOR, le64(x + 12) * SECTOR + base, le32(x + 8) == 1};
    }
  }
  free(tab);
  return n;
}

// ---- files ----------------------------------------------------------------------
static int rm_one(const char *p, const struct stat *st, int type, struct FTW *f) {
  (void)st, (void)type, (void)f;
  remove(p);
  return 0;
}
static void rm_rf(const char *p) { nftw(p, rm_one, 32, FTW_DEPTH | FTW_PHYS); }

static int is_dir(const char *p) {
  struct stat st;
  return !stat(p, &st) && S_ISDIR(st.st_mode);
}

// ---- APEXes -----------------------------------------------------------------------
// (name, version) from apex_manifest.pb: fields 1 (string) and 2 (int64).
static int apex_manifest(const unsigned char *pb, size_t n, char *name, size_t cap, uint64_t *version) {
  size_t i = 0;
  name[0] = 0;
  *version = 0;
  while (i < n) {
    uint64_t key = 0, v = 0;
    for (int s = 0; i < n; s += 7) {
      key |= (uint64_t)(pb[i] & 0x7F) << s;
      if (!(pb[i++] & 0x80)) break;
    }
    unsigned field = (unsigned)(key >> 3), wire = (unsigned)(key & 7);
    if (wire == 0 || wire == 2) {
      for (int s = 0; i < n; s += 7) {
        v |= (uint64_t)(pb[i] & 0x7F) << s;
        if (!(pb[i++] & 0x80)) break;
      }
      if (wire == 0 && field == 2) *version = v;
      if (wire == 2) {
        if (v > n - i) return -1;
        if (field == 1 && v < cap) {
          memcpy(name, pb + i, v);
          name[v] = 0;
        }
        i += v;
      }
    } else if (wire == 5) {
      i += 4;
    } else if (wire == 1) {
      i += 8;
    } else {
      return -1;
    }
  }
  return name[0] ? 0 : -1;
}

static int by_name(const void *a, const void *b) { return strcmp(*(char *const *)a, *(char *const *)b); }

static int ends_with(const char *s, const char *suf) {
  size_t a = strlen(s), b = strlen(suf);
  return a >= b && !strcmp(s + a - b, suf);
}

// The APEXes in /system/apex, each into /apex/<name> as apexd would mount
// it, and apex-info-list.xml; prints their names.
static void flatten_apexes(const char *root, const char *work) {
  char dir[PATH_MAX], path[PATH_MAX], tmp[PATH_MAX], dest[PATH_MAX];
  pathf(dir, "%s/system/apex", root);
  DIR *d = opendir(dir);
  if (!d) return;
  char **names = 0;
  size_t n = 0;
  for (struct dirent *de; (de = readdir(d));) {
    if (!ends_with(de->d_name, ".apex") && !ends_with(de->d_name, ".capex")) continue;
    names = realloc(names, (n + 1) * sizeof *names);
    names[n++] = strdup(de->d_name);
  }
  closedir(d);
  qsort(names, n, sizeof *names, by_name);
  FILE *list = 0;
  printf("apexes:");
  int first = 1;
  for (size_t i = 0; i < n; i++) {
    pathf(path, "%s/%s", dir, names[i]);
    struct stat st;
    if (stat(path, &st) || !S_ISREG(st.st_mode)) continue;
    int fd = open(path, O_RDONLY | O_CLOEXEC), zfd = fd, tfd = -1;
    if (fd < 0) die("%s: %s", path, strerror(errno));
    uint64_t zbase = 0, zsize = (uint64_t)st.st_size;
    struct zent e;
    if (ends_with(names[i], ".capex")) {  // a compressed APEX: the APEX is its member original_apex
      if (zip_find(fd, 0, zsize, "original_apex", 0, &e)) die("%s: no original_apex", path);
      if (e.method == 0) {
        zbase = e.data;
        zsize = e.usize;
      } else {
        pathf(tmp, "%s/original.apex", work);
        tfd = open(tmp, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
        if (tfd < 0) die("%s: %s", tmp, strerror(errno));
        zip_extract(fd, &e, tfd, path);
        zfd = tfd;
        zsize = e.usize;
      }
    }
    char name[256];
    uint64_t version;
    size_t pbn;
    pathf(tmp, "%s/manifest.pb", work);
    if (zip_find(zfd, zbase, zsize, "apex_manifest.pb", 0, &e)) die("%s: no apex_manifest.pb", path);
    unsigned char *pb = zip_read(zfd, &e, &pbn, tmp);
    if (apex_manifest(pb, pbn, name, sizeof name, &version) || strchr(name, '/')) die("%s: bad apex_manifest.pb", path);
    free(pb);
    if (zip_find(zfd, zbase, zsize, "apex_payload.img", 0, &e)) die("%s: no apex_payload.img", path);
    struct vol v;
    int pfd = -1;
    if (e.method == 0) {
      vol_one(&v, zfd, e.data, e.usize);
    } else {
      pathf(tmp, "%s/payload.img", work);
      pfd = open(tmp, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
      if (pfd < 0) die("%s: %s", tmp, strerror(errno));
      zip_extract(zfd, &e, pfd, path);
      vol_one(&v, pfd, 0, e.usize);
    }
    if (!is_ext4(&v)) {
      fprintf(stderr, "  skipping apex %s: payload is not ext4\n", name);
    } else {
      pathf(dest, "%s/apex/%s", root, name);
      rm_rf(dest);
      pathf(tmp, "%s/apex", root);
      if (mkdir(tmp, 0777) && errno != EEXIST) die("%s: %s", tmp, strerror(errno));
      dump_root(&v, dest, name);
      if (!list) {
        pathf(tmp, "%s/apex/apex-info-list.xml", root);
        list = fopen(tmp, "w");
        if (!list) die("%s: %s", tmp, strerror(errno));
        fputs("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<apex-info-list>\n", list);
      }
      // What apexd writes at boot; linkerconfig and others read it.
      fprintf(list,
              "    <apex-info moduleName=\"%s\" modulePath=\"/system/apex/%s\" "
              "preinstalledModulePath=\"/system/apex/%s\" versionCode=\"%llu\" versionName=\"\" "
              "isFactory=\"true\" isActive=\"true\" lastUpdateMillis=\"0\" "
              "provideSharedApexLibs=\"false\" />\n",
              name, names[i], names[i], (unsigned long long)version);
      printf("%s %s", first ? "" : ",", name);
      first = 0;
    }
    if (pfd >= 0) {
      close(pfd);
      pathf(tmp, "%s/payload.img", work);
      unlink(tmp);
    }
    if (tfd >= 0) {
      close(tfd);
      pathf(tmp, "%s/original.apex", work);
      unlink(tmp);
    }
    close(fd);
  }
  if (!list) {  // as mkguest: the list is written whenever /system/apex exists
    pathf(tmp, "%s/apex", root);
    mkdir(tmp, 0777);
    pathf(tmp, "%s/apex/apex-info-list.xml", root);
    list = fopen(tmp, "w");
    if (!list) die("%s: %s", tmp, strerror(errno));
    fputs("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<apex-info-list>\n", list);
  }
  fputs("</apex-info-list>\n", list);
  fclose(list);
  printf("\n");
  for (size_t i = 0; i < n; i++) free(names[i]);
  free(names);
}

// ---- symlinks ---------------------------------------------------------------------
// Python's posixpath semantics, as mkguest uses them: the components of an
// absolute path after normpath (".." at the root stays at the root).
static int components(const char *p, char **out, int max, char *store) {
  int n = 0;
  strcpy(store, p);
  char *save;
  for (char *s = strtok_r(store, "/", &save); s; s = strtok_r(0, "/", &save)) {
    if (!strcmp(s, ".")) continue;
    if (!strcmp(s, "..")) {
      if (n) n--;
      continue;
    }
    if (n == max) return -1;
    out[n++] = s;
  }
  return n;
}

// relpath(normpath(target), start): both absolute.
static int relpath(const char *target, const char *start, char *out, size_t cap) {
  static char sa[PATH_MAX], sb[PATH_MAX];
  char *a[512], *b[512];
  int na = components(target, a, 512, sa), nb = components(start, b, 512, sb);
  if (na < 0 || nb < 0) return -1;
  int i = 0;
  while (i < na && i < nb && !strcmp(a[i], b[i])) i++;
  size_t o = 0;
  out[0] = 0;
  for (int k = i; k < nb; k++) o += (size_t)snprintf(out + o, o < cap ? cap - o : 0, "%s..", o ? "/" : "");
  for (int k = i; k < na; k++) o += (size_t)snprintf(out + o, o < cap ? cap - o : 0, "%s%s", o ? "/" : "", a[k]);
  if (!o) o = (size_t)snprintf(out, cap, ".");
  return o < cap ? 0 : -1;
}

static const char *walk_root;
static size_t walk_root_len;
static long n_relative;

static int relativize_one(const char *p, const struct stat *st, int type, struct FTW *f) {
  (void)st, (void)f;
  if (type != FTW_SL && type != FTW_SLN) return 0;
  char t[PATH_MAX], gdir[PATH_MAX], rel[PATH_MAX];
  ssize_t n = readlink(p, t, sizeof t - 1);
  if (n <= 0) return 0;
  t[n] = 0;
  if (t[0] != '/') return 0;
  for (size_t i = 0; i < sizeof HOST_ONLY / sizeof *HOST_ONLY; i++) {
    size_t h = strlen(HOST_ONLY[i]);
    if (!strncmp(t, HOST_ONLY[i], h) && (t[h] == 0 || t[h] == '/')) return 0;
  }
  // The guest directory holding the link, with "/." replaced by "/" as
  // mkguest does (it then normalizes).
  const char *d = p + walk_root_len;
  const char *slash = strrchr(d, '/');
  size_t dl = slash ? (size_t)(slash - d) : 0;
  char raw[PATH_MAX];
  if (dl) pathf(raw, "%.*s", (int)dl, d);
  else pathf(raw, "/");
  size_t o = 0;
  for (size_t i = 0; raw[i] && o + 1 < sizeof gdir;) {
    if (raw[i] == '/' && raw[i + 1] == '.') {
      gdir[o++] = '/';
      i += 2;
    } else {
      gdir[o++] = raw[i++];
    }
  }
  gdir[o] = 0;
  if (relpath(t, gdir, rel, sizeof rel)) return 0;
  if (unlink(p) || symlink(rel, p)) die("%s: %s", p, strerror(errno));
  n_relative++;
  return 0;
}

// ---- main -------------------------------------------------------------------------
int main(int argc, char **argv) {
  if (argc != 3) {
    fprintf(stderr, "usage: mos-unpack SOURCE DEST\n  SOURCE: the SDK's system image zip, or its system.img\n");
    return 2;
  }
  const char *src = argv[1], *root = argv[2];
  char work[PATH_MAX], img[PATH_MAX], path[PATH_MAX];
  struct stat st;
  if (!lstat(root, &st)) die("%s exists already", root);
  pathf(work, "%s.work", root);
  rm_rf(work);
  if (mkdir(work, 0700)) die("%s: %s", work, strerror(errno));
  setvbuf(stdout, 0, _IOLBF, 0);

  int fd = open(src, O_RDONLY | O_CLOEXEC);
  if (fd < 0 || fstat(fd, &st)) die("%s: %s", src, strerror(errno));
  unsigned char magic[4];
  rd(fd, 0, magic, 4);
  if (le32(magic) == 0x04034b50u) {  // the SDK's zip: its system.img
    struct zent e;
    if (zip_find(fd, 0, (uint64_t)st.st_size, "system.img", 1, &e)) die("%s: no system.img in it", src);
    pathf(img, "%s/system.img", work);
    int out = open(img, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (out < 0) die("%s: %s", img, strerror(errno));
    printf("system.img: %llu bytes\n", (unsigned long long)e.usize);
    zip_extract(fd, &e, out, "system.img");
    close(fd);
    fd = out;
    if (fstat(fd, &st)) die("%s: %s", img, strerror(errno));
  }

  struct part parts[64], lp[64];
  int np = gpt_parts(fd, parts, 64);
  if (np >= 0) {
    for (int i = 0; i < np; i++)
      if (!strcmp(parts[i].name, "super")) {
        int nl = lp_parts(fd, parts[i].v.r[0].src, lp, 64);
        for (int k = 0; k < nl && np < 64; k++) parts[np++] = lp[k];  // later entries win, as mkguest's dict update
      }
  } else if ((np = lp_parts(fd, 0, parts, 64)) < 0) {
    struct vol v;
    vol_one(&v, fd, 0, (uint64_t)st.st_size);
    if (!is_ext4(&v)) die("%s: no GPT, super or ext4 found", src);
    strcpy(parts[0].name, "system");
    parts[0].v = v;
    np = 1;
  }
  const struct vol *found[4] = {0};
  printf("partitions:");
  int first = 1;
  for (int k = 0; k < 4; k++) {
    const struct vol *v = 0;
    char ab[48];
    snprintf(ab, sizeof ab, "%s_a", PARTITIONS[k]);  // A/B images name them system_a etc.
    for (int i = np - 1; i >= 0; i--)  // the last of a name, if it has any extents (else its _a)
      if (!strcmp(parts[i].name, PARTITIONS[k])) {
        if (parts[i].v.n) v = &parts[i].v;
        break;
      }
    for (int i = np - 1; i >= 0 && !v; i--)
      if (!strcmp(parts[i].name, ab)) {
        if (parts[i].v.n) v = &parts[i].v;
        break;
      }
    if (!v || !vol_size(v)) continue;
    if (!is_ext4(v)) {
      fprintf(stderr, "  skipping %s: not ext4 (erofs is not supported yet)\n", PARTITIONS[k]);
      continue;
    }
    found[k] = v;
  }
  for (int k = 0; k < 4; k++)  // in sorted order, as mkguest prints them
    for (int j = 0; j < 4; j++) {
      int rank = 0;
      for (int m = 0; m < 4; m++) rank += found[m] && strcmp(PARTITIONS[m], PARTITIONS[j]) < 0;
      if (found[j] && rank == k) {
        printf("%s %s", first ? "" : ",", PARTITIONS[j]);
        first = 0;
      }
    }
  printf("\n");
  if (!found[0]) die("no ext4 system partition found in %s", src);

  if (mkdir(root, 0777)) die("%s: %s", root, strerror(errno));
  dump_root(found[0], root, "system");
  pathf(path, "%s/system/bin", root);
  if (!is_dir(path)) {  // not system-as-root: the partition is /system itself
    char tmpd[PATH_MAX];
    pathf(tmpd, "%s.sys", root);
    pathf(path, "%s/system", root);
    if (rename(root, tmpd) || mkdir(root, 0777) || rename(tmpd, path)) die("%s: %s", root, strerror(errno));
  }
  for (int k = 1; k < 4; k++) {
    if (!found[k]) continue;
    pathf(path, "%s/%s", root, PARTITIONS[k]);
    if (!lstat(path, &st) && S_ISLNK(st.st_mode)) unlink(path);
    dump_root(found[k], path, PARTITIONS[k]);
  }
  close(fd);
  pathf(img, "%s/system.img", work);
  unlink(img);
  printf("files: %ld, directories: %ld, symlinks: %ld\n", n_files, n_dirs, n_links);
  flatten_apexes(root, work);
  walk_root = root;
  walk_root_len = strlen(root);
  nftw(root, relativize_one, 32, FTW_PHYS);
  printf("relative symlinks: %ld\n", n_relative);
  rm_rf(work);
  return 0;
}
