// mos-render: the VM's GPU (docs/M3.md, step 2). The guest's emulator
// graphics stack (goldfish-opengl: libEGL_emulation, gralloc, hwcomposer)
// encodes its GLES and renderControl calls into a byte stream over the
// goldfish pipe's "opengles" service. In the Android emulator the host half
// of that stream is gfxstream's renderer; here it is the same renderer, run
// headless in its own process, which the VM's pipe server hands each
// graphics connection to (runtime/render_proto.h). The renderer draws with
// the host's EGL and GLES (egl2egl: Mesa on a Linux machine; the phone's own
// driver later), and composes the guest's display itself (host composition):
// the frames go to the app that shows the VM (.mos/display:
// runtime/display_proto.h), and to .mos/screen.png twice a second and when
// the screen holds still.
//
//   mos-render [-s WIDTHxHEIGHT] LISTEN_FD LIFE_FD DIR
//
// mos-run starts it (-g): LISTEN_FD listens on DIR/render (DIR is the VM's
// .mos/), and the renderer exits when LIFE_FD hangs up (the VM powered off).
// Everything it and gfxstream say goes to DIR/render.log.
//
// Per connection, as the emulator's pipe services do it:
//   opengles       a RenderChannel (gfxstream's own render thread decodes
//                  it); one thread copies the guest's bytes into it, one
//                  copies the replies back
//   GLProcessPipe  the confirmation (100) in, a 64-bit process id out; when
//                  the guest process closes it (it exited), the renderer
//                  frees what that process left behind
//   refcount       a color buffer's 32-bit handle in; the gralloc holds the
//                  connection as long as the buffer lives, and closing it
//                  (in every process) frees the buffer (RefCountPipe)
//
// The pixels a guest process drew with the CPU come by address (DMA): see
// "the guest's buffers" below.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <zlib.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "gfxstream/virtio-gpu-gfxstream-renderer-unstable.h"
#include "gfxstream/virtio-gpu-gfxstream-renderer.h"
#include "host-common/RefcountPipe.h"
#include "host-common/dma_device.h"
#include "host-common/opengles.h"
#include "render-utils/RenderChannel.h"
#include "render-utils/Renderer.h"

extern "C" {
#include "display_proto.h"
#include "render_proto.h"
}

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 1u
#endif

using gfxstream::RenderChannel;
using IoResult = RenderChannel::IoResult;

static std::string dir;
static std::mutex log_lock;

static void say(const char *fmt, ...) {
  std::lock_guard<std::mutex> g(log_lock);
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  fprintf(stderr, "[%5ld.%03ld] mos-render: ", (long)t.tv_sec, t.tv_nsec / 1000000);
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

static bool send_all(int fd, const void *p, size_t n) {
  const char *q = static_cast<const char *>(p);
  while (n) {
    ssize_t w = send(fd, q, n, MSG_NOSIGNAL);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return false;
    q += w;
    n -= (size_t)w;
  }
  return true;
}

static bool recv_all(int fd, void *p, size_t n) {
  char *q = static_cast<char *>(p);
  while (n) {
    ssize_t r = recv(fd, q, n, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return false;
    q += r;
    n -= (size_t)r;
  }
  return true;
}

// ---- the display ------------------------------------------------------------------
// The renderer calls on_post from its own thread before it shows each frame
// the guest composed. The frames go to the app that shows the VM (DIR/display,
// runtime/display_proto.h) and, at most twice a second, to DIR/screen.png
// (written aside, then renamed, so a reader never sees half of one).
//
// The renderer reads frames back asynchronously (a ring of pixel buffers):
// on_post says a frame was shown, and the pixels come from its read-pixels
// callback, called off the render thread, rows top to bottom (the callback's
// own ydir describes its argument, which async readback leaves empty). One
// thread, out(), does that for each frame someone wants: straight into a
// free slot of the app's shared memory, and a copy for the PNG.
//
// That ring runs a frame behind (ReadbackWorkerGl: the frame read back at a
// post is the one before it), so when the guest stops drawing, the last frame
// it showed has not been read: a screen that changed once and then held (the
// home screen replacing "Phone is starting...") would stay one frame old, in
// the window and in screen.png, until the next change. So once no frame has
// come for SETTLE_MS, out() flushes the pipeline, which makes the last frame
// readable and posts it again (the renderer's FlushReadPixelPipeline, as the
// emulator's screen recorder does), and that frame always goes to screen.png.
// A new app gets the screen the same way at once, not at the next change.
static const gfxstream::RendererPtr *renderer;
static std::atomic<unsigned long> frames;
static int disp_w, disp_h;  // the display's size (main)

static std::mutex out_lock;
static std::condition_variable out_cv;
static bool out_frame;  // a frame was shown since out() last looked
static bool out_again;  // a new app: it wants the frame on the screen now
static const int SETTLE_MS = 100;
static thread_local bool flushing, flushed;  // out() flushing: on_post is that frame again

// The app showing the display: its connection and the frames' shared memory
// (gone when the last of the display thread and out() lets go of it).
struct App {
  int fd = -1;
  unsigned char *mem = nullptr;
  size_t slot_bytes = 0;
  bool held[DISPLAY_SLOTS] = {};  // app_lock: written, not yet released
  unsigned long sent = 0, taken = 0;
  ~App() {
    if (mem) munmap(mem, slot_bytes * DISPLAY_SLOTS);
    if (fd >= 0) close(fd);
  }
};
static std::mutex app_lock;
static std::shared_ptr<App> app;  // app_lock

static std::mutex shot_lock;
static std::condition_variable shot_cv;
static bool shot_wanted;
static std::vector<unsigned char> shot_px;

static void put32(std::vector<unsigned char> &v, uint32_t x) {
  for (int s = 24; s >= 0; s -= 8) v.push_back((unsigned char)(x >> s));
}

static void png_chunk(FILE *f, const char *type, const std::vector<unsigned char> &data) {
  std::vector<unsigned char> c;
  put32(c, (uint32_t)data.size());
  c.insert(c.end(), type, type + 4);
  c.insert(c.end(), data.begin(), data.end());
  uLong crc = crc32(0, c.data() + 4, (uInt)(c.size() - 4));
  put32(c, (uint32_t)crc);
  fwrite(c.data(), 1, c.size(), f);
}

// RGBA, rows top to bottom.
static void save_png(const char *path, int w, int h, const unsigned char *px) {
  std::vector<unsigned char> raw((size_t)h * (1 + 4 * (size_t)w));
  for (int y = 0; y < h; y++) {
    unsigned char *row = &raw[(size_t)y * (1 + 4 * (size_t)w)];
    row[0] = 0;  // no filter
    memcpy(row + 1, px + (size_t)y * 4 * w, 4 * (size_t)w);
  }
  uLongf zn = compressBound((uLong)raw.size());
  std::vector<unsigned char> z(zn);
  if (compress2(z.data(), &zn, raw.data(), (uLong)raw.size(), 1) != Z_OK) return;
  z.resize(zn);
  std::string tmp = std::string(path) + ".tmp";
  FILE *f = fopen(tmp.c_str(), "wb");
  if (!f) return;
  static const unsigned char sig[8] = {0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'};
  fwrite(sig, 1, 8, f);
  std::vector<unsigned char> ihdr;
  put32(ihdr, (uint32_t)w);
  put32(ihdr, (uint32_t)h);
  ihdr.insert(ihdr.end(), {8, 6, 0, 0, 0});  // 8-bit RGBA
  png_chunk(f, "IHDR", ihdr);
  png_chunk(f, "IDAT", z);
  png_chunk(f, "IEND", {});
  if (fclose(f) == 0) rename(tmp.c_str(), path);
}

static void saver() {
  std::vector<unsigned char> px;
  for (;;) {
    {
      std::unique_lock<std::mutex> g(shot_lock);
      shot_cv.wait(g, [] { return shot_wanted; });
      shot_wanted = false;
      px.swap(shot_px);
    }
    if (getenv("MOS_RENDER_DEBUG")) {
      size_t nz = 0;
      for (unsigned char b : px) nz += b != 0;
      say("frame %lu: %zu nonzero bytes", frames.load(), nz);
    }
    save_png((dir + "/screen.png").c_str(), disp_w, disp_h, px.data());
  }
}

// One frame to whoever wants it: the app (a free slot) and, when SHOT,
// screen.png. False if the app missed it (it held every slot).
static bool deliver(unsigned long seq, bool shot, std::vector<unsigned char> &px) {
  const size_t bytes = px.size();
  std::shared_ptr<App> a;
  int slot = -1;
  bool want;
  {
    std::lock_guard<std::mutex> g(app_lock);
    want = app != nullptr;
    for (unsigned i = 0; app && i < DISPLAY_SLOTS; i++) {
      if (!app->held[i]) {
        slot = (int)i;
        app->held[i] = true;
        a = app;
        break;
      }
    }
  }
  if (!a && !shot) return !want;  // no one wants this frame (or the app holds every slot)
  unsigned char *dst = a ? a->mem + (size_t)slot * a->slot_bytes : px.data();
  (*renderer)->getReadPixelsCallback()(dst, (uint32_t)bytes, 0);
  if (shot) {
    std::lock_guard<std::mutex> g(shot_lock);
    shot_px.assign(dst, dst + bytes);
    shot_wanted = true;
    shot_cv.notify_one();
  }
  if (a) {
    struct display_msg m = {DISPLAY_FRAME, (uint32_t)slot, (uint32_t)seq, 0};
    std::lock_guard<std::mutex> g(app_lock);
    if (send(a->fd, &m, sizeof m, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)sizeof m) a->sent++;
    else a->held[slot] = false;  // gone: the display thread will see it
  }
  return a || !want;
}

static void out() {
  std::vector<unsigned char> px((size_t)disp_w * disp_h * 4);
  struct timespec last = {0, 0};
  bool settled = true;  // the last frame shown has been read (or none came)
  for (;;) {
    bool flush;
    {
      std::unique_lock<std::mutex> g(out_lock);
      auto ready = [] { return out_frame || out_again; };
      if (settled) out_cv.wait(g, ready);
      else out_cv.wait_for(g, std::chrono::milliseconds(SETTLE_MS), ready);
      flush = !out_frame;  // no new frame: the screen held still, or a new app wants it
      out_frame = out_again = false;
    }
    if (flush && !frames.load()) continue;  // nothing on the screen yet
    if (flush) {  // the last frame, read at last
      flushing = true;
      flushed = false;
      (*renderer)->getFlushReadPixelPipeline()(0);
      flushing = false;
      clock_gettime(CLOCK_MONOTONIC, &last);
      // Again after SETTLE_MS if the app had no free slot for it.
      settled = !flushed || deliver(frames.load(), true, px);
      continue;
    }
    // A post comes once each buffer of the ring has been read into
    // (ReadbackWorkerGl's OK_READY_FOR_READ): from here a flush has a frame.
    settled = false;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    bool shot = (now.tv_sec - last.tv_sec) * 1000 + (now.tv_nsec - last.tv_nsec) / 1000000 >= 500;
    if (shot) last = now;
    deliver(frames.load(), shot, px);
  }
}

static void on_post(void *, uint32_t display, int w, int h, int, int format, int type, unsigned char *) {
  if (flushing) {  // out()'s flush, on its own thread: the last frame again, now readable
    flushed = display == 0;
    return;
  }
  unsigned long n = ++frames;
  if (n == 1) say("first frame: display %u, %dx%d (format %#x, type %#x)", display, w, h, format, type);
  else if (n % 100 == 0) say("%lu frames", n);
  if (display != 0 || w != disp_w || h != disp_h) return;
  std::lock_guard<std::mutex> g(out_lock);
  out_frame = true;
  out_cv.notify_one();
}

// A new app: the frames' shared memory, and the hello with it.
static std::shared_ptr<App> new_app(int c) {
  auto a = std::make_shared<App>();
  a->fd = c;
  a->slot_bytes = (size_t)disp_w * disp_h * 4;
  size_t bytes = a->slot_bytes * DISPLAY_SLOTS;
  int m = (int)syscall(SYS_memfd_create, "mos-display", MFD_CLOEXEC);
  if (m < 0 || ftruncate(m, (off_t)bytes) < 0) {
    say("display: no shared memory for the frames: %s", strerror(errno));
    if (m >= 0) close(m);
    return nullptr;
  }
  void *mem = mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_SHARED, m, 0);
  if (mem == MAP_FAILED) {
    say("display: mmap: %s", strerror(errno));
    close(m);
    return nullptr;
  }
  a->mem = static_cast<unsigned char *>(mem);
  struct display_hello h = {DISPLAY_MAGIC, DISPLAY_VERSION, (uint32_t)disp_w, (uint32_t)disp_h,
                            (uint32_t)disp_w * 4, DISPLAY_SLOTS, (uint32_t)a->slot_bytes, 0};
  struct iovec iov = {&h, sizeof h};
  char ctl[CMSG_SPACE(sizeof(int))] = {};
  struct msghdr mh = {};
  mh.msg_iov = &iov;
  mh.msg_iovlen = 1;
  mh.msg_control = ctl;
  mh.msg_controllen = sizeof ctl;
  struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cm), &m, sizeof m);
  ssize_t w = sendmsg(c, &mh, MSG_NOSIGNAL);
  close(m);
  if (w != (ssize_t)sizeof h) {
    say("display: the hello did not go out: %s", w < 0 ? strerror(errno) : "short");
    return nullptr;
  }
  return a;
}

// The display's listening socket and the app's releases, one app at a time.
static void display(int lfd) {
  std::shared_ptr<App> cur;
  for (;;) {
    struct pollfd p[2] = {{lfd, POLLIN, 0}, {cur ? cur->fd : -1, POLLIN, 0}};
    if (poll(p, 2, -1) < 0) {
      if (errno == EINTR) continue;
      say("display: poll: %s", strerror(errno));
      return;
    }
    if (cur && p[1].revents) {
      struct display_msg m;
      ssize_t r = recv(cur->fd, &m, sizeof m, MSG_WAITALL);
      if (r == (ssize_t)sizeof m) {
        if (m.type == DISPLAY_RELEASE && m.slot < DISPLAY_SLOTS) {
          std::lock_guard<std::mutex> g(app_lock);
          cur->held[m.slot] = false;
          unsigned long t = ++cur->taken;
          if (t == 1 || t == 10 || t % 100 == 0) say("display: the app took frame %lu (%lu shown)", t, frames.load());
        }
      } else if (!(r < 0 && errno == EINTR)) {
        std::lock_guard<std::mutex> g(app_lock);
        say("display: the app went away (%lu frames sent, %lu taken)", cur->sent, cur->taken);
        if (app == cur) app.reset();
        cur.reset();
      }
    }
    if (p[0].revents & POLLIN) {
      int c = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
      if (c < 0) continue;
      std::shared_ptr<App> a = new_app(c);
      if (!a) {
        close(c);
        continue;
      }
      say("display: an app connected (%dx%d)%s", disp_w, disp_h, cur ? ", in place of the last one" : "");
      {
        std::lock_guard<std::mutex> g(app_lock);
        app = cur = a;
      }
      std::lock_guard<std::mutex> g(out_lock);  // out(): the screen as it is, for it
      out_again = true;
      out_cv.notify_one();
    }
  }
}

// ---- the guest's buffers ----------------------------------------------------------
// A guest process that drew a buffer with the CPU (software rendering, a
// software video decoder, an app's lockCanvas) unlocks it, and the mapper
// (goldfish-opengl's mapper3) sends rcUpdateColorBufferDMA with the
// physical address of the buffer's memory, a block of the goldfish address
// space device, instead of the pixels. In the emulator that address is in
// the guest's RAM, which QEMU shares with the renderer; gfxstream asks its
// DMA callbacks for the host address, and without them it crashes. Here the
// block is part of a memfd the guest process maps (runtime/asdev.c), and its
// address names the memfd's inode and the offset (render_proto.h): the
// callback finds the mapping in the process's maps and reads the pixels
// (read_guest: same user; on Android, an app may ptrace its own processes,
// untrusted_app_all.te). Which process: each render thread
// serves one guest thread, so the one that answered last time first, then
// every process with a rendering connection.
static std::mutex gles_lock;
static std::unordered_map<int, int> gles_pids;  // gles_lock: pid -> connections

static void gles_pid(int pid, int d) {
  std::lock_guard<std::mutex> g(gles_lock);
  if ((gles_pids[pid] += d) <= 0) gles_pids.erase(pid);
}

// Where process pid maps offset off of the address space memfd with inode
// ino: the address, the bytes from there to the mapping's end, and whether
// the mapping is readable.
static bool find_block(int pid, uint64_t ino, uint64_t off, uintptr_t *at, size_t *len, bool *readable) {
  char path[32];
  snprintf(path, sizeof path, "/proc/%d/maps", pid);
  FILE *f = fopen(path, "re");
  if (!f) return false;
  char line[1024];
  bool found = false;
  while (!found && fgets(line, sizeof line, f)) {
    unsigned long lo, hi;
    unsigned long long pgoff, inode;
    unsigned maj, min;
    char perms[8];
    int n = 0;
    if (sscanf(line, "%lx-%lx %7s %llx %x:%x %llu %n", &lo, &hi, perms, &pgoff, &maj, &min, &inode, &n) < 7 ||
        inode != ino || !strstr(line + n, "goldfish_address_space") || off < pgoff || off - pgoff >= hi - lo)
      continue;
    *at = lo + (uintptr_t)(off - pgoff);
    *len = hi - *at;
    *readable = perms[0] == 'r';
    found = true;
  }
  fclose(f);
  return found;
}

// len bytes at address at of process pid. goldfish-opengl maps the blocks
// PROT_WRITE only, which process_vm_readv refuses; the kernel reads those for
// /proc/PID/mem, as for a debugger (the same permission: ptrace).
static bool read_guest(int pid, uintptr_t at, size_t len, bool readable, unsigned char *dst, int *err) {
  if (readable) {
    struct iovec mine = {dst, len}, theirs = {reinterpret_cast<void *>(at), len};
    ssize_t r = process_vm_readv(pid, &mine, 1, &theirs, 1, 0);
    if (r == (ssize_t)len) return true;
    *err = r < 0 ? errno : EIO;
    return false;
  }
  char path[32];
  snprintf(path, sizeof path, "/proc/%d/mem", pid);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    *err = errno;
    return false;
  }
  size_t got = 0;
  while (got < len) {
    ssize_t n = pread(fd, dst + got, len - got, (off_t)(at + got));
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      *err = n < 0 ? errno : EIO;
      break;
    }
    got += (size_t)n;
  }
  close(fd);
  return got == len;
}

static const size_t kZeros = 256u << 20;
static void *zeros;  // what an address we can't read gives: read-only zero pages, none in memory

static void *dma_get(uint64_t paddr) {
  static thread_local std::vector<unsigned char> px;
  static thread_local int last = -1;
  static std::atomic<int> told{0};
  uint64_t off = paddr - RENDER_AS_PHYS_BASE, ino = off >> RENDER_AS_OPEN_SHIFT;
  std::vector<int> pids;
  if (last > 0) pids.push_back(last);
  {
    std::lock_guard<std::mutex> g(gles_lock);
    for (auto &p : gles_pids)
      if (p.first != last) pids.push_back(p.first);
  }
  int err = 0;
  for (int pid : pids) {
    uintptr_t at;
    size_t len;
    bool readable;
    if (paddr < RENDER_AS_PHYS_BASE || !find_block(pid, ino, off, &at, &len, &readable)) continue;
    if (len > kZeros) len = kZeros;
    if (px.size() < len) px.resize(len);
    if (read_guest(pid, at, len, readable, px.data(), &err)) {
      static std::atomic<int> firsts{0};
      if (last != pid && firsts++ < 20)
        say("rcUpdateColorBufferDMA: pixels from process %d (%zu bytes, %s)", pid, len,
            readable ? "process_vm_readv" : "/proc/PID/mem");
      last = pid;
      return px.data();
    }
  }
  if (told++ < 5)
    say("rcUpdateColorBufferDMA: the pixels at %#llx: %s (the buffer shows black)", (unsigned long long)paddr,
        err ? strerror(err) : "no guest process maps them");
  return zeros;
}

static void dma_unlock(uint64_t) {}

// ---- connections ------------------------------------------------------------------

// One guest rendering connection: a RenderChannel, whose render thread
// decodes and runs what the guest sends.
static void serve_gles(int fd, std::string first, std::string who, int pid) {
  gfxstream::RenderChannelPtr ch = (*renderer)->createRenderChannel(nullptr, (uint32_t)-1);
  if (!ch) {
    say("%s: no render channel", who.c_str());
    close(fd);
    return;
  }
  gles_pid(pid, 1);
  std::thread replies([&ch, fd] {
    for (;;) {
      ch->waitUntilReadable();
      RenderChannel::Buffer b;
      IoResult r = ch->tryRead(&b);
      if (r == IoResult::TryAgain) continue;
      if (r != IoResult::Ok || !send_all(fd, b.data(), b.size())) break;
    }
    shutdown(fd, SHUT_RDWR);  // the render thread is gone: end the guest's stream
  });
  auto push = [&ch](const char *p, size_t n) {
    RenderChannel::Buffer b(p, p + n);
    for (;;) {
      IoResult r = ch->tryWrite(std::move(b));
      if (r == IoResult::Ok) return true;
      if (r == IoResult::Error) return false;
      ch->waitUntilWritable();
    }
  };
  bool ok = first.empty() || push(first.data(), first.size());
  static thread_local char buf[1 << 16];
  while (ok) {
    ssize_t r = recv(fd, buf, sizeof buf, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;  // the guest closed it (its thread or process is gone)
    ok = push(buf, (size_t)r);
  }
  ch->stop();
  replies.join();
  gles_pid(pid, -1);
  close(fd);
}

static std::atomic<uint64_t> next_puid{1};

static void serve_process(int fd, std::string first, std::string who, int pid) {
  int32_t confirm = 0;
  size_t have = first.size() < sizeof confirm ? first.size() : sizeof confirm;
  memcpy(&confirm, first.data(), have);
  if (!recv_all(fd, reinterpret_cast<char *>(&confirm) + have, sizeof confirm - have)) {
    close(fd);
    return;
  }
  uint64_t puid = next_puid++;
  (*renderer)->onGuestGraphicsProcessCreate(puid);
  send_all(fd, &puid, sizeof puid);
  say("%s[%d]: process id %llu (confirmation %d)", who.c_str(), pid, (unsigned long long)puid,
      (int)confirm);
  char sink[256];
  for (;;) {  // until the process is gone
    ssize_t r = recv(fd, sink, sizeof sink, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
  }
  (*renderer)->cleanupProcGLObjects(puid);
  close(fd);
}

// The guest frees color buffers only by closing these (Android 12's
// allocator3 never calls rcCloseColorBuffer).
static void serve_refcount(int fd, std::string first) {
  uint32_t handle = 0;
  size_t have = first.size() < sizeof handle ? first.size() : sizeof handle;
  memcpy(&handle, first.data(), have);
  bool ok = recv_all(fd, reinterpret_cast<char *>(&handle) + have, sizeof handle - have);
  char sink[64];
  while (ok) {
    ssize_t r = recv(fd, sink, sizeof sink, 0);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) break;
  }
  // The emulator's own refcount pipe, in the library: closing it calls the
  // callback the renderer registered, which drops the color buffer. (Not
  // FrameBuffer::getFB() from here: an inline read of the library's static,
  // which this program would see through a copy of its own, always null.)
  if (ok && handle) {
    static android::emulation::RefcountPipe::Service service;
    auto *ref = service.create(nullptr, nullptr, ANDROID_PIPE_DEFAULT);
    AndroidPipeBuffer buf = {reinterpret_cast<uint8_t *>(&handle), sizeof handle};
    ref->onGuestSend(&buf, 1, nullptr);
    ref->onGuestClose(PIPE_CLOSE_GRACEFUL);  // deletes it
  }
  close(fd);
}

// One hand-over from the pipe server: the hello, the bytes after it, the fd.
static void take(int lfd) {
  int c = accept4(lfd, nullptr, nullptr, SOCK_CLOEXEC);
  if (c < 0) return;
  render_hello h{};
  char ctl[CMSG_SPACE(sizeof(int))];
  struct iovec iov = {&h, sizeof h};
  struct msghdr m = {};
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  m.msg_control = ctl;
  m.msg_controllen = sizeof ctl;
  ssize_t r = recvmsg(c, &m, MSG_CMSG_CLOEXEC | MSG_WAITALL);
  int fd = -1;
  for (struct cmsghdr *cm = CMSG_FIRSTHDR(&m); cm; cm = CMSG_NXTHDR(&m, cm))
    if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) memcpy(&fd, CMSG_DATA(cm), sizeof fd);
  std::string first(r == (ssize_t)sizeof h && h.n <= (1 << 20) ? h.n : 0, '\0');
  bool ok = r == (ssize_t)sizeof h && fd >= 0 && h.n <= (1 << 20) && recv_all(c, &first[0], first.size());
  close(c);
  if (!ok) {
    say("bad hand-over");
    if (fd >= 0) close(fd);
    return;
  }
  h.who[sizeof h.who - 1] = 0;
  std::string who = h.who;
  if (h.service == RENDER_OPENGLES) {
    std::thread(serve_gles, fd, std::move(first), who + "[" + std::to_string(h.pid) + "]", h.pid).detach();
  } else if (h.service == RENDER_PROCESS) {
    std::thread(serve_process, fd, std::move(first), who, h.pid).detach();
  } else if (h.service == RENDER_REFCOUNT) {
    std::thread(serve_refcount, fd, std::move(first)).detach();
  } else {
    say("%s[%d]: unknown service %u", who.c_str(), h.pid, h.service);
    close(fd);
  }
}

// ---- start --------------------------------------------------------------------------
static void on_fence(void *, struct stream_renderer_fence *) {}

// The VM's own GPU, as its profile names it (docs/M5.md, step 2): DIR/gpu,
// "vendor=..." and "renderer=..." lines, which the guest's GL_VENDOR and
// GL_RENDERER then say (render/gfxstream-strings.patch reads them from the
// environment). Without the file, gfxstream's own: "Google (host vendor)",
// "Android Emulator OpenGL ES Translator (host GPU)".
static void own_gpu() {
  FILE *f = fopen((dir + "/gpu").c_str(), "re");
  if (!f) return;
  char l[512];
  while (fgets(l, sizeof l, f)) {
    l[strcspn(l, "\r\n")] = 0;
    const char *v = strchr(l, '=');
    if (!v || !v[1]) continue;
    std::string k(l, v - l);
    if (k == "vendor") setenv("MOS_GL_VENDOR", v + 1, 1);
    else if (k == "renderer") setenv("MOS_GL_RENDERER", v + 1, 1);
    else continue;
    say("the guest's GL_%s: %s", k == "vendor" ? "VENDOR" : "RENDERER", v + 1);
  }
  fclose(f);
}

int main(int argc, char **argv) {
  int w = 720, h = 1280, o;
  while ((o = getopt(argc, argv, "s:")) != -1) {
    if (o != 's' || sscanf(optarg, "%dx%d", &w, &h) != 2 || w <= 0 || h <= 0) {
      fprintf(stderr, "usage: mos-render [-s WIDTHxHEIGHT] LISTEN_FD LIFE_FD DIR\n");
      return 2;
    }
  }
  if (argc - optind != 3) {
    fprintf(stderr, "usage: mos-render [-s WIDTHxHEIGHT] LISTEN_FD LIFE_FD DIR\n");
    return 2;
  }
  int lfd = atoi(argv[optind]), life = atoi(argv[optind + 1]);
  dir = argv[optind + 2];
  disp_w = w, disp_h = h;
  int log = open((dir + "/render.log").c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC, 0600);
  if (log >= 0) {
    dup2(log, 1);
    dup2(log, 2);
    close(log);
  }
  setvbuf(stdout, nullptr, _IOLBF, 0);
  setvbuf(stderr, nullptr, _IOLBF, 0);
  signal(SIGPIPE, SIG_IGN);

  // The VM powers off: the keeper's end of the life line goes away.
  std::thread([life] {
    struct pollfd p = {life, POLLIN, 0};
    while (poll(&p, 1, -1) < 0 && errno == EINTR) {
    }
    say("the VM is gone; exiting after %lu frames", frames.load());
    unlink((dir + "/" DISPLAY_SOCK).c_str());
    _exit(0);
  }).detach();

  // gfxstream's own start-up (crosvm and QEMU use the same call), headless
  // on the host's EGL. Off: what the guest's virtio-gpu transport needs
  // (this guest uses the pipe) and native sync (no goldfish_sync device yet).
  // On: freeing color buffers when their refcount connections close.
  setenv("EGL_PLATFORM", "surfaceless", 0);  // Mesa without a window system
  own_gpu();
  static const char features[] =
      "VirtioGpuNext:disabled,VirtioGpuNativeSync:disabled,VirtioGpuFenceContexts:disabled,"
      "GlAsyncSwap:disabled,RefCountPipe:enabled";
  int cookie;
  stream_renderer_param params[] = {
      {STREAM_RENDERER_PARAM_USER_DATA, (uint64_t)(uintptr_t)&cookie},
      {STREAM_RENDERER_PARAM_RENDERER_FLAGS, STREAM_RENDERER_FLAGS_USE_EGL_BIT |
                                                 STREAM_RENDERER_FLAGS_USE_GLES_BIT |
                                                 STREAM_RENDERER_FLAGS_USE_SURFACELESS_BIT},
      {STREAM_RENDERER_PARAM_FENCE_CALLBACK, (uint64_t)(uintptr_t)on_fence},
      {STREAM_RENDERER_PARAM_WIN0_WIDTH, (uint64_t)w},
      {STREAM_RENDERER_PARAM_WIN0_HEIGHT, (uint64_t)h},
      {STREAM_RENDERER_PARAM_RENDERER_FEATURES, (uint64_t)(uintptr_t)features},
  };
  say("starting gfxstream: display %dx%d", w, h);
  int e = stream_renderer_init(params, sizeof params / sizeof *params);
  renderer = &android_getOpenglesRenderer();
  if (e || !*renderer) {
    say("gfxstream did not start (%d)", e);
    return 1;
  }
  // The DMA callbacks (above), in place of the emulator's, which gfxstream's
  // start-up set and which need QEMU.
  zeros = mmap(nullptr, kZeros, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (zeros == MAP_FAILED) zeros = nullptr;
  emugl::set_emugl_dma_get_host_addr(dma_get);
  emugl::set_emugl_dma_unlock(dma_unlock);
  auto hw = (*renderer)->getHardwareStrings();
  say("renderer ready: %s / %s / %s", hw.vendor.c_str(), hw.renderer.c_str(), hw.version.c_str());
  // The display's socket, for the app (a stale one from an earlier boot goes).
  std::string dpath = dir + "/" DISPLAY_SOCK;
  struct sockaddr_un da = {};
  da.sun_family = AF_UNIX;
  int dfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (dpath.size() < sizeof da.sun_path) memcpy(da.sun_path, dpath.c_str(), dpath.size() + 1);
  unlink(dpath.c_str());
  if (dfd < 0 || dpath.size() >= sizeof da.sun_path || bind(dfd, (struct sockaddr *)&da, sizeof da) < 0 ||
      listen(dfd, 2) < 0) {
    say("no display socket %s: %s", dpath.c_str(), strerror(errno));
  } else {
    std::thread(display, dfd).detach();
  }
  std::thread(saver).detach();
  std::thread(out).detach();
  (*renderer)->setPostCallback(on_post, nullptr, false, 0);

  for (;;) {
    struct pollfd p = {lfd, POLLIN, 0};
    if (poll(&p, 1, -1) < 0) {
      if (errno == EINTR) continue;
      return 1;
    }
    take(lfd);
  }
}
