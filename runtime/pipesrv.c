// mos-pipesrv: the host half of the Android emulator's goldfish pipe, one per
// VM (docs/M3.md). The guest's emulator HALs (Android 12's
// device/generic/goldfish and goldfish-opengl) open /dev/goldfish_pipe, write
// "pipe:<service>" with its NUL, then read and write a byte stream. The
// runtime turns that open into a connection to this server's socket in the
// VM's .mos/ directory (intercept.c), the way Anbox's pipe connection creator
// serves an unmodified emulator guest half outside QEMU. The server reads the
// service name and answers as the emulator's own services do (the Android
// emulator's QemuMiscPipe, boot properties and sensors; gfxstream's
// GLProcessPipe):
//
//   qemud:<name>     messages framed by a 4-hex-digit length, both ways
//                    (the guest's qemud.cpp)
//     boot-properties  "list": each name=value line of .mos/boot-properties,
//                    then a lone NUL, then the end of the stream (qemu-props
//                    sets them as properties)
//     sensors        "list-sensors": the mask of the VM's sensors (none yet)
//   QemuMiscPipe     a 32-bit length and the message, both ways: "OK" to
//                    heartbeat and bootcomplete, random bytes to
//                    get_random=N, "KO" to anything else
//   GLProcessPipe    the 32-bit confirmation (100) in, a 64-bit process id out
//   opengles         GLES and render-control calls
//   refcount         a color buffer's handle in; the buffer goes when it closes
//
// The last three belong to the VM's renderer when it has one (mos-run -g):
// the server hands those connections over whole (render_proto.h), with what
// the guest already wrote, and is out of them. Without one, GLProcessPipe is
// answered here, opengles records the client's flags and first call, then
// ends the stream, and refcount is no such service.
//
// Any other service is logged and its stream ended. The server ends a stream
// by shutting it down for writing: the guest's reads see the end, and its
// writes are drained (no SIGPIPE: the device returns errors, it sends no
// signals) until it closes. Everything goes to .mos/pipe.log.
//
// One single-threaded poll loop. Replies are small and sent whole.
#define _GNU_SOURCE
#include "rt.h"
#include "render_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

enum { MAXCONN = 512, BUFCAP = 4096 };
enum { S_NAME, S_PROPS, S_SENSORS, S_MISC, S_PROC, S_GL, S_REF, S_IDLE, S_DRAIN, S_GONE };

struct conn {
  int fd, svc, offered;  // offered: to the renderer already
  pid_t pid;
  char who[24];   // the guest process: its name (comm)
  char name[64];  // the service
  size_t n;
  unsigned char buf[BUFCAP];
};

static struct conn *conns[MAXCONN];
static int nconn, dir_fd = -1;
static FILE *log_;
static uint64_t next_puid = 1;

static void plog(const struct conn *c, const char *fmt, ...) {
  if (!log_) return;
  if (c) fprintf(log_, "%s[%d] %s: ", c->who, (int)c->pid, c->name[0] ? c->name : "-");
  va_list ap;
  va_start(ap, fmt);
  vfprintf(log_, fmt, ap);
  va_end(ap);
  fputc('\n', log_);
  fflush(log_);
}

static void send_all(struct conn *c, const void *p, size_t n) {
  const char *q = p;
  while (n) {
    ssize_t w = send(c->fd, q, n, MSG_NOSIGNAL);
    if (w < 0 && errno == EINTR) continue;
    if (w <= 0) return;  // the guest closed it
    q += w;
    n -= (size_t)w;
  }
}

static void end_stream(struct conn *c) {
  shutdown(c->fd, SHUT_WR);
  c->svc = S_DRAIN;
}

// ---- qemud services -------------------------------------------------------------
static void qemud_send(struct conn *c, const char *msg, size_t n) {
  char out[4 + 1024];
  if (n > sizeof out - 4) n = sizeof out - 4;
  snprintf(out, 5, "%04zx", n);
  memcpy(out + 4, msg, n);
  send_all(c, out, 4 + n);
}

// The VM's boot properties: .mos/boot-properties, one name=value per line
// (tools/mkguest.py writes it).
static void list_boot_properties(struct conn *c) {
  int fd = openat(dir_fd, "boot-properties", O_RDONLY | O_CLOEXEC);
  FILE *f = fd >= 0 ? fdopen(fd, "r") : NULL;
  char line[512];
  int count = 0;
  while (f && fgets(line, sizeof line, f)) {
    size_t k = strcspn(line, "\r\n");
    line[k] = 0;
    if (!k || line[0] == '#' || !strchr(line, '=')) continue;
    qemud_send(c, line, k);
    count++;
  }
  if (f) fclose(f);
  else if (fd >= 0) close(fd);
  qemud_send(c, "", 1);  // a lone NUL ends the list
  plog(c, "list: %d properties", count);
  end_stream(c);  // the emulator closes the client after the list
}

static void qemud_message(struct conn *c, const char *m, size_t n) {
  if (c->svc == S_PROPS) {
    if (n == 4 && !memcmp(m, "list", 4)) list_boot_properties(c);
    else plog(c, "unknown command \"%.*s\"", (int)n, m);
    return;
  }
  // sensors
  if (n == 12 && !memcmp(m, "list-sensors", 12)) {
    qemud_send(c, "0", 1);
    plog(c, "list-sensors: none");
  } else {
    plog(c, "\"%.*s\"", (int)(n > 80 ? 80 : n), m);
  }
}

// ---- QemuMiscPipe -------------------------------------------------------------------
static void misc_reply(struct conn *c, const void *p, int32_t n) {
  send_all(c, &n, sizeof n);
  send_all(c, p, (size_t)n);
}

static void misc_message(struct conn *c, const char *m, size_t n) {
  int bytes = 0;
  if ((n >= 9 && !memcmp(m, "heartbeat", 9)) || (n >= 12 && !memcmp(m, "bootcomplete", 12))) {
    misc_reply(c, "OK", 3);
    plog(c, "%.*s", (int)strnlen(m, n), m);
  } else if (n > 11 && !memcmp(m, "get_random=", 11) && sscanf(m + 11, "%d", &bytes) == 1 && bytes > 0 &&
             bytes <= BUFCAP) {
    unsigned char r[BUFCAP];
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    ssize_t got = fd >= 0 ? read(fd, r, (size_t)bytes) : -1;
    if (fd >= 0) close(fd);
    if (got == bytes) misc_reply(c, r, bytes);
    else misc_reply(c, "KO", 3);
    plog(c, "get_random: %d bytes", bytes);
  } else {
    misc_reply(c, "KO", 3);
    plog(c, "unknown message \"%.*s\"", (int)strnlen(m, n > 80 ? 80 : n), m);
  }
}

// ---- opengles -------------------------------------------------------------------------
// renderControl's first opcodes (goldfish-opengl's renderControl_opcodes.h).
static const char *rc_name(uint32_t op) {
  static const char *const names[] = {
    "rcGetRendererVersion", "rcGetEGLVersion", "rcQueryEGLString", "rcGetGLString",
    "rcGetNumConfigs", "rcGetConfigs", "rcChooseConfig", "rcGetFBParam",
  };
  return op >= 10000 && op < 10000 + sizeof names / sizeof *names ? names[op - 10000] : "?";
}

// ---- the renderer ---------------------------------------------------------------------
// Hand c (a graphics service) to the VM's renderer, with the bytes it holds.
// 0 if the renderer took it (c is then S_GONE), -1 if there is none.
static int hand_over(struct conn *c) {
  if (c->offered || (c->svc != S_GL && c->svc != S_PROC && c->svc != S_REF)) return -1;
  c->offered = 1;
  int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "/proc/self/fd/%d/%s", dir_fd, RENDER_SOCK);
  if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof a)) {
    if (s >= 0) close(s);
    return -1;
  }
  struct render_hello h = {.service = c->svc == S_GL     ? RENDER_OPENGLES
                                     : c->svc == S_PROC ? RENDER_PROCESS
                                                        : RENDER_REFCOUNT,
                           .pid = c->pid,
                           .n = (uint32_t)c->n};
  snprintf(h.who, sizeof h.who, "%s", c->who);
  struct iovec iov[2] = {{&h, sizeof h}, {c->buf, c->n}};
  union { char b[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } u;
  memset(&u, 0, sizeof u);
  struct msghdr m = {.msg_iov = iov, .msg_iovlen = 2, .msg_control = u.b, .msg_controllen = sizeof u.b};
  struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
  cm->cmsg_level = SOL_SOCKET;
  cm->cmsg_type = SCM_RIGHTS;
  cm->cmsg_len = CMSG_LEN(sizeof(int));
  memcpy(CMSG_DATA(cm), &c->fd, sizeof(int));
  ssize_t w;
  while ((w = sendmsg(s, &m, MSG_NOSIGNAL)) < 0 && errno == EINTR) {
  }
  close(s);
  if (w != (ssize_t)(sizeof h + c->n)) {
    plog(c, "hand-over to the renderer failed: %s", w < 0 ? strerror(errno) : "short write");
    return -1;
  }
  plog(c, "handed to the renderer");
  c->svc = S_GONE;
  c->n = 0;
  return 0;
}

// ---- connections -------------------------------------------------------------------
static void start_service(struct conn *c, const char *name) {
  if (strncmp(name, "pipe:", 5)) {
    plog(c, "not a pipe name: \"%.40s\"", name);
    end_stream(c);
    return;
  }
  snprintf(c->name, sizeof c->name, "%s", name + 5);
  static const struct { const char *name; int svc; } svcs[] = {
    {"qemud:boot-properties", S_PROPS}, {"qemud:sensors", S_SENSORS},
    {"QemuMiscPipe", S_MISC}, {"GLProcessPipe", S_PROC}, {"opengles", S_GL}, {"refcount", S_REF},
  };
  for (size_t i = 0; i < sizeof svcs / sizeof *svcs; i++)
    if (!strcmp(c->name, svcs[i].name)) {
      c->svc = svcs[i].svc;
      plog(c, "connected");
      return;
    }
  plog(c, "no such service");
  end_stream(c);
}

// Handle the start of c->buf; returns the bytes used, 0 to wait for more.
static size_t handle(struct conn *c) {
  switch (c->svc) {
    case S_NAME: {
      unsigned char *z = memchr(c->buf, 0, c->n);
      if (!z) return 0;
      start_service(c, (const char *)c->buf);
      return (size_t)(z - c->buf) + 1;
    }
    case S_PROPS:
    case S_SENSORS: {
      if (c->n < 4) return 0;
      char h[5], *e;
      memcpy(h, c->buf, 4);
      h[4] = 0;
      unsigned long size = strtoul(h, &e, 16);
      if (*e || 4 + size > BUFCAP) {
        plog(c, "bad frame header \"%s\"", h);
        end_stream(c);
        return c->n;
      }
      if (c->n < 4 + size) return 0;
      qemud_message(c, (const char *)c->buf + 4, size);
      return 4 + size;
    }
    case S_MISC: {
      int32_t len;
      if (c->n < sizeof len) return 0;
      memcpy(&len, c->buf, sizeof len);
      if (len < 0 || sizeof len + (size_t)len > BUFCAP) {
        plog(c, "bad length %d", (int)len);
        end_stream(c);
        return c->n;
      }
      if (c->n < sizeof len + (size_t)len) return 0;
      misc_message(c, (const char *)c->buf + sizeof len, (size_t)len);
      return sizeof len + (size_t)len;
    }
    case S_PROC: {
      if (!hand_over(c)) return 0;
      int32_t confirm;
      if (c->n < sizeof confirm) return 0;
      memcpy(&confirm, c->buf, sizeof confirm);
      uint64_t id = next_puid++;
      send_all(c, &id, sizeof id);
      plog(c, "confirmation %d, process id %llu", (int)confirm, (unsigned long long)id);
      c->svc = S_IDLE;
      return sizeof confirm;
    }
    case S_REF:  // the renderer's alone
      if (!hand_over(c)) return 0;
      plog(c, "no renderer");
      end_stream(c);
      return c->n;
    case S_GL: {
      if (!hand_over(c)) return 0;
      uint32_t w[3];  // client flags, then the first call's opcode and size
      if (c->n < sizeof w) return 0;
      memcpy(w, c->buf, sizeof w);
      plog(c, "client flags %#x, first call %u (%s), %u bytes; no renderer yet", w[0], w[1], rc_name(w[1]),
           w[2]);
      end_stream(c);
      return c->n;
    }
    default:  // S_IDLE, S_DRAIN
      return c->n;
  }
}

static void on_data(struct conn *c) {
  for (;;) {
    size_t used = c->n ? handle(c) : 0;
    if (!used) break;
    memmove(c->buf, c->buf + used, c->n - used);
    c->n -= used;
  }
  if (!c->n) hand_over(c);  // a graphics service that sent only its name so far
  if (c->n == BUFCAP) {
    plog(c, "message too long");
    end_stream(c);
    c->n = 0;
  }
}

static void add_conn(int fd) {
  struct conn *c = nconn < MAXCONN ? calloc(1, sizeof *c) : NULL;
  if (!c) {
    plog(NULL, "too many connections");
    close(fd);
    return;
  }
  c->fd = fd;
  struct ucred cr;
  socklen_t cl = sizeof cr;
  if (!getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cr, &cl)) c->pid = cr.pid;
  snprintf(c->who, sizeof c->who, "?");
  char p[64];
  snprintf(p, sizeof p, "/proc/%d/comm", (int)c->pid);
  int cf = open(p, O_RDONLY | O_CLOEXEC);
  if (cf >= 0) {
    ssize_t k = read(cf, c->who, sizeof c->who - 1);
    if (k > 0) c->who[strcspn(c->who, "\n")] = 0;
    close(cf);
  }
  conns[nconn++] = c;
}

static void drop_conn(int i) {
  struct conn *c = conns[i];
  if (c->svc != S_DRAIN && c->svc != S_NAME && c->svc != S_GONE) plog(c, "closed");
  close(c->fd);
  free(c);
  conns[i] = conns[--nconn];
}

// Serve until the keeper's end of `life` goes away (the VM powered off).
static void serve(int life, int lfd) {
  static struct pollfd p[MAXCONN + 2];
  for (;;) {
    int k = 0;
    p[k++] = (struct pollfd){.fd = life, .events = POLLIN};
    p[k++] = (struct pollfd){.fd = lfd, .events = POLLIN};
    for (int i = 0; i < nconn; i++) p[k++] = (struct pollfd){.fd = conns[i]->fd, .events = POLLIN};
    if (poll(p, (nfds_t)k, -1) < 0) {
      if (errno == EINTR) continue;
      return;
    }
    if (p[0].revents) return;
    for (int i = nconn - 1; i >= 0; i--) {  // backwards: drop_conn moves the last one here
      if (!p[2 + i].revents) continue;
      struct conn *c = conns[i];
      ssize_t r = read(c->fd, c->buf + c->n, BUFCAP - c->n);
      if (r > 0) {
        c->n += (size_t)r;
        if (c->svc == S_DRAIN) c->n = 0;
        else on_data(c);
        if (c->svc == S_GONE) drop_conn(i);  // the renderer has it now
      } else if (r == 0 || (errno != EINTR && errno != EAGAIN)) {
        drop_conn(i);
      }
    }
    if (p[1].revents & POLLIN) {
      int fd = accept4(lfd, NULL, NULL, SOCK_CLOEXEC);
      if (fd >= 0) add_conn(fd);
    }
  }
}

// Start the server for the VM whose directory is dir (the tree's .mos/),
// detached (a grandchild, so guest processes never see it as their child).
// It listens before this returns, so the guest finds the pipe from its
// first process on. Returns the keeper's end of the life line (the server
// exits when it closes), or -errno.
int rt_pipesrv_start(const char *dir) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv)) return -errno;
  int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  int dfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "/proc/self/fd/%d/%s", dfd, RT_PIPE_SOCK);
  if (s < 0 || dfd < 0 || (unlinkat(dfd, RT_PIPE_SOCK, 0) && errno != ENOENT) ||
      bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 64)) {
    int e = errno;
    if (s >= 0) close(s);
    if (dfd >= 0) close(dfd);
    close(sv[0]);
    close(sv[1]);
    return -e;
  }
  pid_t pid = fork();
  if (pid < 0) {
    int e = errno;
    close(s), close(dfd), close(sv[0]), close(sv[1]);
    return -e;
  }
  if (pid == 0) {
    if (fork() != 0) _exit(0);
    prctl(PR_SET_NAME, "mos-pipesrv", 0, 0, 0);
    setsid();
    signal(SIGPIPE, SIG_IGN);
    int lf = openat(dfd, "pipe.log", O_WRONLY | O_CREAT | O_TRUNC | O_APPEND | O_CLOEXEC, 0600);
    int nul = open("/dev/null", O_RDWR);
    for (int fd = 0; fd < 3; fd++) dup2(nul, fd);
    // Hold nothing of the guest's (pipes it waits on, the other socket end).
    for (int fd = 3; fd < 4096; fd++)
      if (fd != sv[0] && fd != s && fd != dfd && fd != lf) close(fd);
    dir_fd = dfd;
    if (lf >= 0) log_ = fdopen(lf, "a");
    plog(NULL, "mos-pipesrv: serving the goldfish pipe");
    serve(sv[0], s);
    _exit(0);
  }
  close(s);
  close(dfd);
  close(sv[0]);
  int st;
  while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
  }
  return sv[1];
}
