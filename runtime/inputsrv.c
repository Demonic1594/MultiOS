// mos-inputsrv: the VM's input devices, one server per VM (docs/M4.md, step
// 1; the protocol: input_proto.h). Today one device, a multi-touch screen
// over the VM's display.
//
// At boot it writes the touchscreen's description to .mos/input/event0 and
// binds the device, a unix socket, at the VM's /dev/input/event0, before the
// guest's first process: the framework's EventHub finds it in its first scan,
// as a phone's built-in touchscreen. Guest opens of it are connections
// (intercept.c); evdev ioctls on them are answered by the runtime from the
// description (input.c). Clients send pointer actions on .mos/input/ctl;
// each becomes one frame of the multi-touch protocol B (slots, tracking ids,
// BTN_TOUCH, SYN_REPORT), as twoyi turns MotionEvents into it, sent to every
// open connection of the device with CLOCK_MONOTONIC times. A connection
// that can't take a frame (its reader stopped reading) misses it, as the
// kernel's evdev buffer overflows; one that takes part of a frame is closed.
//
// Detached like the pipe server, until the keeper closes the life line. Its
// log: .mos/input.log. One poll loop.
#define _GNU_SOURCE
#include "rt.h"
#include "input_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define EV_SYN 0x00
#define EV_KEY 0x01
#define EV_ABS 0x03
#define SYN_REPORT 0
#define BTN_TOUCH 0x14a
#define ABS_MT_SLOT 0x2f
#define ABS_MT_POSITION_X 0x35
#define ABS_MT_POSITION_Y 0x36
#define ABS_MT_TRACKING_ID 0x39
#define INPUT_PROP_DIRECT 0x01
#define BUS_VIRTUAL 0x06

struct ev64 {  // the guest's struct input_event (64-bit: a timeval of longs)
  int64_t sec, usec;
  uint16_t type, code;
  int32_t value;
};

#define MAX_GUESTS 32
#define MAX_CTLS 8
#define MAX_FRAME 32

static FILE *log_;
static int guests[MAX_GUESTS], nguests;
static struct ctl {
  int fd;
  size_t n;
  char buf[256];
} ctls[MAX_CTLS];
static int nctls;
static struct ev64 frame[MAX_FRAME];
static int nframe, cur_slot = -1, next_tid, ndown;
static int down[INPUT_POINTERS];
static unsigned long frames_sent, frames_missed;

static void ilog(const char *fmt, ...) {
  if (!log_) return;
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  fprintf(log_, "[%5ld.%03ld] ", (long)ts.tv_sec, ts.tv_nsec / 1000000);
  va_list ap;
  va_start(ap, fmt);
  vfprintf(log_, fmt, ap);
  va_end(ap);
  fputc('\n', log_);
  fflush(log_);
}

static void setbit(uint8_t *map, unsigned b) { map[b / 8] |= (uint8_t)(1u << (b % 8)); }

static void describe(struct input_dev *d) {
  memset(d, 0, sizeof *d);
  d->magic = INPUT_MAGIC;
  d->version = INPUT_VERSION;
  // The emulator image's own configuration file for its touchscreen applies
  // (/vendor/usr/idc/virtio_input_multi_touch_1.idc: internal, a touch
  // screen, orientation-aware). An identity profile picks names later (M5).
  snprintf(d->name, sizeof d->name, "virtio_input_multi_touch_1");
  d->bustype = BUS_VIRTUAL;
  d->id_version = 1;
  d->driver_version = 0x010001;
  setbit(d->ev, EV_SYN);
  setbit(d->ev, EV_KEY);
  setbit(d->ev, EV_ABS);
  setbit(d->key, BTN_TOUCH);
  setbit(d->prop, INPUT_PROP_DIRECT);
  static const struct { unsigned code; int max; } axes[] = {
      {ABS_MT_SLOT, INPUT_POINTERS - 1},
      {ABS_MT_POSITION_X, INPUT_DISPLAY_W - 1},
      {ABS_MT_POSITION_Y, INPUT_DISPLAY_H - 1},
      {ABS_MT_TRACKING_ID, 65535},
  };
  for (size_t i = 0; i < sizeof axes / sizeof *axes; i++) {
    setbit(d->abs, axes[i].code);
    d->absinfo[axes[i].code].maximum = axes[i].max;
  }
}

// ---- the touchscreen's frames -----------------------------------------------------
static void put(uint16_t type, uint16_t code, int32_t value) {
  if (nframe < MAX_FRAME - 1) frame[nframe++] = (struct ev64){0, 0, type, code, value};
}

static void drop_guest(int i, const char *why) {
  ilog("a guest connection closed (%s); %d open", why, nguests - 1);
  close(guests[i]);
  guests[i] = guests[--nguests];
}

static void flush(void) {
  put(EV_SYN, SYN_REPORT, 0);
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  for (int i = 0; i < nframe; i++) frame[i].sec = ts.tv_sec, frame[i].usec = ts.tv_nsec / 1000;
  size_t n = (size_t)nframe * sizeof *frame;
  for (int i = 0; i < nguests;) {
    ssize_t w = send(guests[i], frame, n, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (w == (ssize_t)n) {
      frames_sent++;
    } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if (frames_missed++ % 100 == 0) ilog("a guest connection missed a frame (%lu missed)", frames_missed);
    } else {
      drop_guest(i, w < 0 ? strerror(errno) : "it took part of a frame");
      continue;
    }
    i++;
  }
  nframe = 0;
}

static void slot(int s) {
  if (cur_slot != s) put(EV_ABS, ABS_MT_SLOT, s), cur_slot = s;
}

static int clampi(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }

static void pointer_up(int id) {
  slot(id);
  put(EV_ABS, ABS_MT_TRACKING_ID, -1);
  down[id] = 0;
  if (--ndown == 0) put(EV_KEY, BTN_TOUCH, 0);
}

// One client line.
static void command(const char *line) {
  char op = 0;
  int id = -1, x = 0, y = 0;
  int n = sscanf(line, " %c %d %d %d", &op, &id, &x, &y);
  if (n < 1) return;
  if (op == 'c') {
    for (int i = 0; i < INPUT_POINTERS; i++)
      if (down[i]) pointer_up(i);
    if (nframe) flush();
    return;
  }
  if (n < 2 || id < 0 || id >= INPUT_POINTERS || ((op == 'd' || op == 'm') && n < 4)) {
    ilog("not understood: %s", line);
    return;
  }
  x = clampi(x, 0, INPUT_DISPLAY_W - 1);
  y = clampi(y, 0, INPUT_DISPLAY_H - 1);
  switch (op) {
    case 'd':
      slot(id);
      if (!down[id]) {
        put(EV_ABS, ABS_MT_TRACKING_ID, next_tid);
        next_tid = (next_tid + 1) & 0xffff;
        down[id] = 1;
        if (ndown++ == 0) put(EV_KEY, BTN_TOUCH, 1);
      }
      put(EV_ABS, ABS_MT_POSITION_X, x);
      put(EV_ABS, ABS_MT_POSITION_Y, y);
      break;
    case 'm':
      if (!down[id]) return;
      slot(id);
      put(EV_ABS, ABS_MT_POSITION_X, x);
      put(EV_ABS, ABS_MT_POSITION_Y, y);
      break;
    case 'u':
      if (!down[id]) return;
      pointer_up(id);
      break;
    default:
      ilog("not understood: %s", line);
      return;
  }
  flush();
}

static void ctl_data(struct ctl *c) {
  for (;;) {
    char *nl = memchr(c->buf, '\n', c->n);
    if (!nl) break;
    *nl = 0;
    command(c->buf);
    size_t used = (size_t)(nl - c->buf) + 1;
    memmove(c->buf, nl + 1, c->n - used);
    c->n -= used;
  }
  if (c->n == sizeof c->buf) c->n = 0;  // a line too long: drop it
}

// ---- the server ---------------------------------------------------------------------
static void serve(int life, int dev_lfd, int ctl_lfd) {
  for (;;) {
    struct pollfd p[3 + MAX_GUESTS + MAX_CTLS];
    int k = 0;
    p[k++] = (struct pollfd){.fd = life, .events = POLLIN};
    p[k++] = (struct pollfd){.fd = dev_lfd, .events = POLLIN};
    p[k++] = (struct pollfd){.fd = ctl_lfd, .events = POLLIN};
    for (int i = 0; i < nguests; i++) p[k++] = (struct pollfd){.fd = guests[i], .events = POLLIN};
    for (int i = 0; i < nctls; i++) p[k++] = (struct pollfd){.fd = ctls[i].fd, .events = POLLIN};
    if (poll(p, (nfds_t)k, -1) < 0) {
      if (errno == EINTR) continue;
      return;
    }
    if (p[0].revents) {
      ilog("the VM is gone: %lu frames sent, %lu missed", frames_sent, frames_missed);
      return;
    }
    // Guests write LED states and the like: read and drop; notice closes.
    for (int i = nguests - 1, j = 3 + nguests - 1; i >= 0; i--, j--) {
      if (!p[j].revents) continue;
      char b[512];
      ssize_t r = recv(guests[i], b, sizeof b, MSG_DONTWAIT);
      if (r == 0 || (r < 0 && errno != EAGAIN && errno != EINTR)) drop_guest(i, "the guest closed it");
    }
    for (int i = nctls - 1, j = 3 + nguests + nctls - 1; i >= 0; i--, j--) {
      if (!p[j].revents) continue;
      struct ctl *c = &ctls[i];
      ssize_t r = recv(c->fd, c->buf + c->n, sizeof c->buf - c->n, MSG_DONTWAIT);
      if (r > 0) {
        c->n += (size_t)r;
        ctl_data(c);
      } else if (r == 0 || (errno != EAGAIN && errno != EINTR)) {
        ilog("a client went away");
        close(c->fd);
        *c = ctls[--nctls];
      }
    }
    if (p[1].revents & POLLIN) {
      int fd = accept4(dev_lfd, NULL, NULL, SOCK_CLOEXEC);
      if (fd >= 0 && nguests < MAX_GUESTS) {
        int sz = 256 * 1024;
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
        guests[nguests++] = fd;
        ilog("a guest opened " INPUT_TOUCH "; %d open", nguests);
      } else if (fd >= 0) {
        close(fd);
      }
    }
    if (p[2].revents & POLLIN) {
      int fd = accept4(ctl_lfd, NULL, NULL, SOCK_CLOEXEC);
      if (fd >= 0 && nctls < MAX_CTLS) {
        ctls[nctls++] = (struct ctl){.fd = fd};
        ilog("a client connected");
      } else if (fd >= 0) {
        close(fd);
      }
    }
  }
}

static int listen_at(int dfd, const char *name) {
  int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "/proc/self/fd/%d/%s", dfd, name);
  if (s < 0 || (unlinkat(dfd, name, 0) && errno != ENOENT) || bind(s, (struct sockaddr *)&a, sizeof a) ||
      listen(s, 64)) {
    int e = errno;
    if (s >= 0) close(s);
    errno = e;
    return -1;
  }
  return s;
}

// Start the server for the VM at root, after rt_vm_boot (which makes its
// /dev/input). Its devices are there before this returns. Returns the
// keeper's end of the life line, or -errno.
int rt_inputsrv_start(const char *root) {
  char p[PATH_MAX];
  int sv[2] = {-1, -1}, rfd = -1, idir = -1, dev_lfd = -1, ctl_lfd = -1, e = 0;
  snprintf(p, sizeof p, "%s/.mos/" INPUT_DIR, root);
  mkdir(p, 0700);
  rfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
  idir = open(p, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (rfd < 0 || idir < 0 || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv)) goto fail;
  // The description first: a guest that connects finds it.
  struct input_dev d;
  describe(&d);
  int t = openat(idir, INPUT_TOUCH ".new", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
  if (t < 0) goto fail;
  ssize_t w = write(t, &d, sizeof d);
  close(t);
  if (w != (ssize_t)sizeof d) {
    errno = EIO;
    goto fail;
  }
  if (renameat(idir, INPUT_TOUCH ".new", idir, INPUT_TOUCH)) goto fail;
  // Bound through the root fd, so a guest connection's peer is
  // .../dev/input/event0 (input.c knows the device by that).
  if ((dev_lfd = listen_at(rfd, INPUT_GUEST_DIR "/" INPUT_TOUCH)) < 0) goto fail;
  if ((ctl_lfd = listen_at(idir, INPUT_CTL)) < 0) goto fail;
  pid_t pid = fork();
  if (pid < 0) goto fail;
  if (pid == 0) {
    if (fork() != 0) _exit(0);
    prctl(PR_SET_NAME, "mos-inputsrv", 0, 0, 0);
    setsid();
    signal(SIGPIPE, SIG_IGN);
    int dfd = open(root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    int lf = dfd >= 0 ? openat(dfd, ".mos/input.log", O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC, 0600) : -1;
    int nul = open("/dev/null", O_RDWR);
    for (int fd = 0; fd < 3; fd++) dup2(nul, fd);
    for (int fd = 3; fd < 4096; fd++)
      if (fd != sv[0] && fd != dev_lfd && fd != ctl_lfd && fd != lf) close(fd);
    if (lf >= 0) log_ = fdopen(lf, "a");
    ilog("mos-inputsrv: serving %s (%s, %dx%d)", INPUT_GUEST_DIR "/" INPUT_TOUCH, d.name, INPUT_DISPLAY_W,
         INPUT_DISPLAY_H);
    serve(sv[0], dev_lfd, ctl_lfd);
    _exit(0);
  }
  close(dev_lfd), close(ctl_lfd), close(rfd), close(idir), close(sv[0]);
  int st;
  while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
  }
  return sv[1];
fail:
  e = errno ? errno : EIO;
  if (dev_lfd >= 0) close(dev_lfd);
  if (ctl_lfd >= 0) close(ctl_lfd);
  if (rfd >= 0) close(rfd);
  if (idir >= 0) close(idir);
  if (sv[0] >= 0) close(sv[0]), close(sv[1]);
  return -e;
}

// mos-run -I ROOT LINE...: send each line to the VM's input server. "w MS"
// waits MS milliseconds instead (for gestures). Returns an exit status.
int rt_input_client(const char *root, int argc, char **argv) {
  char p[PATH_MAX];
  snprintf(p, sizeof p, "%s/.mos/" INPUT_DIR, root);
  int dfd = open(p, O_PATH | O_DIRECTORY | O_CLOEXEC);
  int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "/proc/self/fd/%d/" INPUT_CTL, dfd);
  if (dfd < 0 || s < 0 || connect(s, (struct sockaddr *)&a, sizeof a)) {
    fprintf(stderr, "mos-run: no input server in %s: %s\n", p, strerror(errno));
    return 1;
  }
  for (int i = 0; i < argc; i++) {
    int ms;
    if (sscanf(argv[i], " w %d", &ms) == 1) {
      struct timespec ts = {ms / 1000, (long)(ms % 1000) * 1000000};
      while (nanosleep(&ts, &ts) && errno == EINTR) {
      }
      continue;
    }
    char line[128];
    int n = snprintf(line, sizeof line, "%s\n", argv[i]);
    if (n <= 0 || n >= (int)sizeof line || send(s, line, (size_t)n, MSG_NOSIGNAL) != n) {
      fprintf(stderr, "mos-run: input: %s: %s\n", argv[i], strerror(errno));
      return 1;
    }
  }
  close(s);
  close(dfd);
  return 0;
}
