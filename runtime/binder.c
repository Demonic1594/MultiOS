// Binder emulation, guest side: /dev/binder, /dev/hwbinder and /dev/vndbinder
// for guest processes, backed by the broker (binderd.c) over the protocol in
// binder_proto.h.
//
// A binder fd the guest gets from open() is one end of a SOCK_SEQPACKET
// connection to the broker (the opening thread's), placed in the runtime's
// reserved fd range so that the seccomp filter traps ioctl/mmap/close on it.
// Other threads get connections of their own on first use. Because the guest's
// fd is a real socket, poll/epoll on it work: the broker sends a doorbell
// message on it when work is waiting.
//
// Runs inside the SIGSYS handler: freestanding (see rt.h).
#define _GNU_SOURCE
#include "binder_proto.h"
#include "rtlib.h"

#include <errno.h>
#include <linux/android/binder.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>

#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 1U
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

int rt_fd_base = 1536;
int rt_binder_ctl = -1;
int rt_root_fd = -1;

#define ALIGN8(x) (((x) + 7) & ~(size_t)7)
#define MAX_PROC 16
#define MAX_THREAD 256

struct bproc {
  int fd;  // the guest's binder fd; 0 = free slot
  int pid, ctx, nonblock;
  uint64_t token;
  int memfd;  // the receive buffer, once mapped
};
struct bthread {
  int fd;  // the binder fd this connection belongs to; 0 = free slot
  int pid, tid;
  int sock;  // == fd for the opener's connection
  char *stage;
  uint32_t seq;
};
static struct bproc procs[MAX_PROC];
static struct bthread threads[MAX_THREAD];
static int lock_word, table_pid;

RT_NOSSP static long getpid_(void) { return SYS(__NR_getpid, 0, 0, 0, 0, 0, 0); }
RT_NOSSP static long gettid_(void) { return SYS(__NR_gettid, 0, 0, 0, 0, 0, 0); }

// ---- table lock -------------------------------------------------------------------
// Signals are blocked while the lock is held: a guest signal handler that ran
// in the middle and used binder would otherwise wait for the lock forever.
RT_NOSSP static void lock(uint64_t *saved) {
  uint64_t all = ~0ULL;
  SYS(__NR_rt_sigprocmask, SIG_SETMASK, &all, saved, 8, 0, 0);
  int pid = (int)getpid_(), seen = __atomic_load_n(&table_pid, __ATOMIC_ACQUIRE);
  if (seen != pid && seen != -pid &&
      __atomic_compare_exchange_n(&table_pid, &seen, -pid, 0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
    // First use in this process, or a forked child: entries of the parent
    // are not ours (their fds stay plain fds here), and a lock one of the
    // parent's other threads held is not held in the child.
    __atomic_store_n(&lock_word, 1, __ATOMIC_RELEASE);
    for (int i = 0; i < MAX_THREAD; i++)
      if (threads[i].fd && threads[i].pid != pid) {
        if (threads[i].sock != threads[i].fd) rt_close(threads[i].sock);
        rt_munmap(threads[i].stage, MB_STAGE_SIZE);
        threads[i].fd = 0;
      }
    for (int i = 0; i < MAX_PROC; i++)
      if (procs[i].fd && procs[i].pid != pid) {
        if (procs[i].memfd) rt_close(procs[i].memfd);
        procs[i].fd = 0;
      }
    __atomic_store_n(&table_pid, pid, __ATOMIC_RELEASE);
    return;
  }
  while (__atomic_load_n(&table_pid, __ATOMIC_ACQUIRE) != pid) SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
  while (__atomic_exchange_n(&lock_word, 1, __ATOMIC_ACQUIRE)) SYS(__NR_sched_yield, 0, 0, 0, 0, 0, 0);
}
RT_NOSSP static void unlock(uint64_t *saved) {
  __atomic_store_n(&lock_word, 0, __ATOMIC_RELEASE);
  SYS(__NR_rt_sigprocmask, SIG_SETMASK, saved, 0, 8, 0, 0);
}

// Callers hold the lock.
RT_NOSSP static struct bproc *find_proc(long fd) {
  if (fd <= 0) return 0;
  for (int i = 0; i < MAX_PROC; i++)
    if (procs[i].fd == fd) return &procs[i];
  return 0;
}
RT_NOSSP static struct bthread *find_thread(long fd, long tid) {
  for (int i = 0; i < MAX_THREAD; i++)
    if (threads[i].fd == fd && threads[i].tid == tid) return &threads[i];
  return 0;
}
// A runtime-private fd: the control socket, another thread's connection, a
// receive buffer.
RT_NOSSP static int is_private(long fd) {
  if (fd == rt_binder_ctl || fd == rt_root_fd) return 1;
  for (int i = 0; i < MAX_THREAD; i++)
    if (threads[i].fd && threads[i].sock == fd && threads[i].sock != threads[i].fd) return 1;
  for (int i = 0; i < MAX_PROC; i++)
    if (procs[i].fd && procs[i].memfd == fd) return 1;
  return 0;
}
RT_NOSSP static struct bthread *free_thread_slot(long pid) {
  for (int i = 0; i < MAX_THREAD; i++)
    if (!threads[i].fd) return &threads[i];
  // Full: drop connections of threads that have exited.
  struct bthread *r = 0;
  for (int i = 0; i < MAX_THREAD; i++) {
    struct bthread *t = &threads[i];
    if (t->sock != t->fd && SYS(__NR_tgkill, pid, t->tid, 0, 0, 0, 0) == -ESRCH) {
      rt_close(t->sock);
      rt_munmap(t->stage, MB_STAGE_SIZE);
      t->fd = 0;
      r = t;
    }
  }
  return r;
}

// ---- messages -----------------------------------------------------------------------
RT_NOSSP static long send_msg(long sock, const void *buf, size_t len, const int *fds, int nfds) {
  struct iovec iov = {(void *)buf, len};
  struct msghdr m;
  union {
    char b[CMSG_SPACE(sizeof(int) * MB_MAX_FDS)];
    struct cmsghdr align;
  } cbuf;
  rt_memset(&m, 0, sizeof m);
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  if (nfds) {
    m.msg_control = cbuf.b;
    m.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
    rt_memcpy(CMSG_DATA(c), fds, sizeof(int) * nfds);
  }
  long r;
  do r = SYS(__NR_sendmsg, sock, &m, MSG_NOSIGNAL, 0, 0, 0);
  while (r == -EINTR);
  return r < 0 ? r : 0;
}

struct msg {
  union {
    struct mb_reply r;
    char b[MB_MSG_MAX];
  } u;
  int nfds;
  int fds[MB_MAX_FDS];
};

// Wait on sock for the reply to request seq, skipping doorbells. If a signal
// interrupts the wait (a handler without SA_RESTART), ask the broker to give
// up the request; its answer is then -EINTR, or the real reply if it was
// already on its way. Returns the reply length, or -errno.
RT_NOSSP static long wait_reply(long sock, uint32_t seq, struct msg *m) {
  int cancelled = 0;
  for (;;) {
    struct iovec iov = {m->u.b, sizeof m->u.b};
    union {
      char b[CMSG_SPACE(sizeof(int) * MB_MAX_FDS)];
      struct cmsghdr align;
    } cbuf;
    struct msghdr h;
    rt_memset(&h, 0, sizeof h);
    h.msg_iov = &iov;
    h.msg_iovlen = 1;
    h.msg_control = cbuf.b;
    h.msg_controllen = sizeof cbuf.b;
    long r = SYS(__NR_recvmsg, sock, &h, MSG_CMSG_CLOEXEC, 0, 0, 0);
    if (r == -EINTR) {
      if (!cancelled) {
        struct mb_req c;
        rt_memset(&c, 0, sizeof c);
        c.op = MB_CANCEL;
        c.seq = seq;
        send_msg(sock, &c, sizeof c, 0, 0);
        cancelled = 1;
      }
      continue;
    }
    if (r < 0) return r;
    if (r == 0) return -EIO;  // the broker is gone
    m->nfds = 0;
    struct cmsghdr *c = CMSG_FIRSTHDR(&h);
    if (c && c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
      m->nfds = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
      rt_memcpy(m->fds, CMSG_DATA(c), sizeof(int) * (size_t)m->nfds);
    }
    if ((size_t)r >= sizeof(struct mb_reply) && m->u.r.op == MB_REPLY && m->u.r.seq == seq) return r;
    // A doorbell, or the answer to a request this thread abandoned.
    for (int i = 0; i < m->nfds; i++) rt_close(m->fds[i]);
  }
}

RT_NOSSP static void fill_req(struct mb_req *q, uint32_t op, uint32_t seq, int ctx, uint64_t token) {
  rt_memset(q, 0, sizeof *q);
  q->op = op;
  q->seq = seq;
  q->pid = (int32_t)getpid_();
  q->tid = (int32_t)gettid_();
  q->euid = rt_cred_euid();
  q->ctx = (uint32_t)ctx;
  q->token = token;
}

// A new connection: our end placed in the reserved range, the broker's end
// and the staging memfd to hand over. Returns our end or -errno.
RT_NOSSP static long new_conn(int *peer, int *stagefd, char **stage) {
  int sv[2];
  long r = SYS(__NR_socketpair, AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv, 0, 0);
  if (r) return r;
  long mfd = SYS(__NR_memfd_create, "mos-binder-stage", MFD_CLOEXEC, 0, 0, 0, 0);
  if (mfd < 0) {
    r = mfd;
    goto fail_sv;
  }
  r = SYS(__NR_ftruncate, mfd, MB_STAGE_SIZE, 0, 0, 0, 0);
  if (r) goto fail_mfd;
  long st = rt_mmap(0, MB_STAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
  if (rt_is_err(st)) {
    r = st;
    goto fail_mfd;
  }
  long fd = SYS(__NR_fcntl, sv[0], F_DUPFD_CLOEXEC, rt_fd_base, 0, 0, 0);
  if (fd >= 0 && fd >= rt_fd_base + RT_FD_SPAN) {
    rt_close(fd);
    fd = -EMFILE;
  }
  if (fd < 0) {
    r = fd;
    rt_munmap((void *)st, MB_STAGE_SIZE);
    goto fail_mfd;
  }
  rt_close(sv[0]);
  *peer = sv[1];
  *stagefd = (int)mfd;
  *stage = (char *)st;
  return fd;
fail_mfd:
  rt_close(mfd);
fail_sv:
  rt_close(sv[0]);
  rt_close(sv[1]);
  return r;
}

// ---- open ---------------------------------------------------------------------------
RT_NOSSP long rt_binder_open(int ctx, long flags) {
  if (rt_binder_ctl < 0) return -ENOENT;
  int peer, stagefd;
  char *stage;
  long fd = new_conn(&peer, &stagefd, &stage);
  if (fd < 0) return fd;
  struct mb_req q;
  fill_req(&q, MB_OPEN, 1, ctx, 0);
  int fds[2] = {peer, stagefd};
  long r = send_msg(rt_binder_ctl, &q, sizeof q, fds, 2);
  rt_close(peer);
  rt_close(stagefd);
  struct msg m;
  if (!r) r = wait_reply(fd, 1, &m);
  if (r >= 0) r = m.u.r.status;
  if (r < 0) {
    rt_munmap(stage, MB_STAGE_SIZE);
    rt_close(fd);
    return r == -EIO ? -ENODEV : r;
  }
  uint64_t saved;
  lock(&saved);
  struct bproc *p = 0;
  struct bthread *t = free_thread_slot(q.pid);
  for (int i = 0; !p && i < MAX_PROC; i++)
    if (!procs[i].fd) p = &procs[i];
  if (!p || !t) {
    unlock(&saved);
    rt_munmap(stage, MB_STAGE_SIZE);
    rt_close(fd);
    return -EMFILE;
  }
  p->fd = (int)fd;
  p->pid = q.pid;
  p->ctx = ctx;
  p->nonblock = !!(flags & O_NONBLOCK);
  p->token = m.u.r.token;
  p->memfd = 0;
  t->fd = (int)fd;
  t->pid = q.pid;
  t->tid = q.tid;
  t->sock = (int)fd;
  t->stage = stage;
  t->seq = 1;
  unlock(&saved);
  return fd;
}

// ---- the calling thread's connection ---------------------------------------------------
struct conn {
  long fd, sock;
  char *stage;
  struct bthread *t;
  int ctx, nonblock, memfd;
  uint64_t token;
};

// 1: fd is a binder fd of this process (c filled in, with a connection for
// the calling thread); 0: it is not; < 0: -errno.
RT_NOSSP static long get_conn(long fd, struct conn *c) {
  uint64_t saved;
  long tid = gettid_();
  lock(&saved);
  struct bproc *p = find_proc(fd);
  if (!p) {
    unlock(&saved);
    return 0;
  }
  c->fd = fd;
  c->ctx = p->ctx;
  c->nonblock = p->nonblock;
  c->memfd = p->memfd;
  c->token = p->token;
  struct bthread *t = find_thread(fd, tid);
  if (t) {
    c->sock = t->sock;
    c->stage = t->stage;
    c->t = t;
    unlock(&saved);
    return 1;
  }
  unlock(&saved);

  // A thread new to this binder fd: announce a connection of its own.
  int peer, stagefd;
  char *stage;
  long sock = new_conn(&peer, &stagefd, &stage);
  if (sock < 0) return sock;
  struct mb_req q;
  fill_req(&q, MB_THREAD, 0, c->ctx, c->token);
  int fds[2] = {peer, stagefd};
  long r = send_msg(rt_binder_ctl, &q, sizeof q, fds, 2);
  rt_close(peer);
  rt_close(stagefd);
  if (r) {
    rt_munmap(stage, MB_STAGE_SIZE);
    rt_close(sock);
    return r;
  }
  lock(&saved);
  t = find_proc(fd) ? free_thread_slot(q.pid) : 0;
  if (!t) {
    unlock(&saved);
    rt_munmap(stage, MB_STAGE_SIZE);
    rt_close(sock);
    return -ENOMEM;
  }
  t->fd = (int)fd;
  t->pid = q.pid;
  t->tid = (int)tid;
  t->sock = (int)sock;
  t->stage = stage;
  t->seq = 0;
  unlock(&saved);
  c->sock = sock;
  c->stage = stage;
  c->t = t;
  return 1;
}

// A simple request on the thread's connection; returns the reply status.
RT_NOSSP static long simple(struct conn *c, uint32_t op, uint64_t a, uint64_t b, uint64_t cc, const int *fds, int nfds) {
  struct mb_req q;
  uint32_t seq = ++c->t->seq;
  fill_req(&q, op, seq, c->ctx, c->token);
  q.a = a;
  q.b = b;
  q.c = cc;
  long r = send_msg(c->sock, &q, sizeof q, fds, nfds);
  if (r) return r;
  struct msg m;
  r = wait_reply(c->sock, seq, &m);
  for (int i = 0; r >= 0 && i < m.nfds; i++) rt_close(m.fds[i]);
  return r < 0 ? r : m.u.r.status;
}

// ---- BINDER_WRITE_READ -----------------------------------------------------------------
// One fd the guest sends: checked, then passed along (SCM_RIGHTS) in object order.
RT_NOSSP static int take_fd(uint32_t fd, int *fds, int *nfds) {
  if (*nfds >= MB_MAX_FDS || SYS(__NR_fcntl, fd, F_GETFD, 0, 0, 0, 0) < 0) return 0;
  fds[(*nfds)++] = (int)fd;
  return 1;
}

// Copy one transaction's data and offsets into the staging area after *top
// and point it there (offsets into the stage); likewise the buffers its
// buffer objects point to (scatter-gather, BINDER_TYPE_PTR). Collect its fds:
// fd objects', and those in fd arrays (BINDER_TYPE_FDA), which live in a
// parent buffer already staged. The broker checks the rest, as the driver.
RT_NOSSP static void stage_txn(struct binder_transaction_data *tr, char *s, size_t *top, int *fds, int *nfds) {
  size_t ds = tr->data_size, os = tr->offsets_size;
  if (ds > MB_STAGE_SIZE || os > MB_STAGE_SIZE || *top + ALIGN8(ds) + ALIGN8(os) > MB_STAGE_SIZE) {
  too_big:  // the broker refuses it (BR_FAILED_REPLY), as the driver would
    tr->data.ptr.buffer = tr->data.ptr.offsets = MB_STAGE_SIZE;
    return;
  }
  size_t doff = *top;
  rt_memcpy(s + doff, (const void *)(uintptr_t)tr->data.ptr.buffer, ds);
  *top += ALIGN8(ds);
  size_t ooff = *top;
  rt_memcpy(s + ooff, (const void *)(uintptr_t)tr->data.ptr.offsets, os);
  *top += ALIGN8(os);
  size_t n = os / sizeof(uint64_t);
  for (size_t i = 0; i < n; i++) {
    uint64_t off;
    rt_memcpy(&off, s + ooff + i * sizeof off, sizeof off);
    if (off > ds || ds - off < sizeof(struct binder_object_header)) continue;
    struct binder_object_header *h = (struct binder_object_header *)(s + doff + off);
    if (h->type == BINDER_TYPE_FD && ds - off >= sizeof(struct binder_fd_object)) {
      struct binder_fd_object *fo = (struct binder_fd_object *)h;
      if (!take_fd(fo->fd, fds, nfds)) fo->hdr.type = 0;  // the broker fails the transaction
    } else if (h->type == BINDER_TYPE_PTR && ds - off >= sizeof(struct binder_buffer_object)) {
      struct binder_buffer_object *bp = (struct binder_buffer_object *)h;
      if (bp->length > MB_STAGE_SIZE || *top + ALIGN8(bp->length) > MB_STAGE_SIZE) goto too_big;
      rt_memcpy(s + *top, (const void *)(uintptr_t)bp->buffer, bp->length);
      bp->buffer = *top;
      *top += ALIGN8(bp->length);
    } else if (h->type == BINDER_TYPE_FDA && ds - off >= sizeof(struct binder_fd_array_object)) {
      struct binder_fd_array_object *fda = (struct binder_fd_array_object *)h;
      uint64_t poff;  // the parent, a buffer object earlier in the list, staged above
      struct binder_buffer_object *parent = NULL;
      if (fda->parent < i) {
        rt_memcpy(&poff, s + ooff + fda->parent * sizeof poff, sizeof poff);
        if (poff <= ds && ds - poff >= sizeof *parent) parent = (struct binder_buffer_object *)(s + doff + poff);
      }
      if (!parent || parent->hdr.type != BINDER_TYPE_PTR || fda->num_fds > MB_MAX_FDS ||
          fda->parent_offset > parent->length ||
          fda->num_fds * sizeof(uint32_t) > parent->length - fda->parent_offset) {
        fda->hdr.type = 0;
        continue;
      }
      for (uint64_t k = 0; k < fda->num_fds; k++) {
        uint32_t fd;
        rt_memcpy(&fd, s + parent->buffer + fda->parent_offset + k * sizeof fd, sizeof fd);
        if (!take_fd(fd, fds, nfds)) {
          fda->hdr.type = 0;
          break;
        }
      }
    }
  }
  tr->data.ptr.buffer = doff;
  tr->data.ptr.offsets = ooff;
}

RT_NOSSP static long write_read(struct conn *c, struct binder_write_read *ubwr) {
  struct binder_write_read bwr;
  rt_memcpy(&bwr, ubwr, sizeof bwr);
  if (bwr.write_consumed > bwr.write_size || bwr.read_consumed > bwr.read_size) return -EINVAL;
  size_t wlen = bwr.write_size - bwr.write_consumed;
  size_t rlen = bwr.read_size - bwr.read_consumed;
  if (wlen > MB_STAGE_SIZE / 4) return -EINVAL;
  if (rlen > MB_MAX_READ) rlen = MB_MAX_READ;

  // The write stream, with every transaction's data copied after it.
  char *s = c->stage;
  rt_memcpy(s, (const char *)(uintptr_t)bwr.write_buffer + bwr.write_consumed, wlen);
  size_t pos = 0, top = ALIGN8(wlen);
  int fds[MB_MAX_FDS], nfds = 0;
  while (pos + 4 <= wlen) {
    uint32_t cmd;
    rt_memcpy(&cmd, s + pos, 4);
    size_t sz = _IOC_SIZE(cmd);
    if (pos + 4 + sz > wlen) break;
    if (cmd == BC_TRANSACTION || cmd == BC_REPLY || cmd == BC_TRANSACTION_SG || cmd == BC_REPLY_SG) {
      struct binder_transaction_data tr;
      rt_memcpy(&tr, s + pos + 4, sizeof tr);
      stage_txn(&tr, s, &top, fds, &nfds);
      rt_memcpy(s + pos + 4, &tr, sizeof tr);
    }
    pos += 4 + sz;
  }

  struct mb_req q;
  uint32_t seq = ++c->t->seq;
  fill_req(&q, MB_WRITE_READ, seq, c->ctx, c->token);
  q.a = wlen;
  q.b = rlen;
  q.c = (c->nonblock ? MB_NONBLOCK : 0) | (bwr.read_consumed == 0 ? MB_FIRST : 0);
  long r = send_msg(c->sock, &q, sizeof q, fds, nfds);
  if (r) return r;
  struct msg m;
  r = wait_reply(c->sock, seq, &m);
  if (r < 0) return r;
  struct mb_reply *rp = &m.u.r;
  size_t nread = rp->nread, nfix = rp->nfix;
  if (nread > rlen || sizeof *rp + nread + 8 * nfix > (size_t)r) nread = nfix = 0;
  const char *body = m.u.b + sizeof *rp;
  if (nread) rt_memcpy((char *)(uintptr_t)bwr.read_buffer + bwr.read_consumed, body, nread);
  // Received fds: write their numbers into the objects that carry them.
  int memfd = c->memfd;
  if (!memfd) {
    uint64_t saved;
    lock(&saved);
    struct bproc *p = find_proc(c->fd);
    memfd = p ? p->memfd : 0;
    unlock(&saved);
  }
  for (int i = 0; i < m.nfds; i++) {
    if ((size_t)i < nfix && memfd) {
      uint64_t off;
      uint32_t v = (uint32_t)m.fds[i];
      rt_memcpy(&off, body + nread + 8 * (size_t)i, 8);
      if (SYS(__NR_pwrite64, memfd, &v, 4, off, 0, 0) == 4) continue;
    }
    rt_close(m.fds[i]);
  }
  ubwr->write_consumed = bwr.write_consumed + rp->write_consumed;
  ubwr->read_consumed = bwr.read_consumed + nread;
  return rp->status;
}

// ---- syscalls --------------------------------------------------------------------------
RT_NOSSP long rt_binder_ioctl(long fd, unsigned long cmd, long arg) {
  struct conn c;
  long r = get_conn(fd, &c);
  if (r == 0) return SYS(__NR_ioctl, fd, cmd, arg, 0, 0, 0);
  if (r < 0) return r;
  switch ((unsigned int)cmd) {
    case BINDER_WRITE_READ:
      return write_read(&c, (struct binder_write_read *)arg);
    case BINDER_VERSION:
      ((struct binder_version *)arg)->protocol_version = BINDER_CURRENT_PROTOCOL_VERSION;
      return 0;
    case BINDER_SET_MAX_THREADS:
      return simple(&c, MB_SET_MAX_THREADS, *(const uint32_t *)arg, 0, 0, 0, 0);
    case BINDER_SET_CONTEXT_MGR:
      return simple(&c, MB_SET_CONTEXT_MGR, 0, 0, 0, 0, 0);
    case BINDER_SET_CONTEXT_MGR_EXT: {
      const struct flat_binder_object *fo = (const void *)arg;
      return simple(&c, MB_SET_CONTEXT_MGR, fo->binder, fo->cookie, fo->flags, 0, 0);
    }
    case BINDER_THREAD_EXIT: {
      r = simple(&c, MB_THREAD_EXIT, 0, 0, 0, 0, 0);
      if (c.sock != c.fd) {  // the opener's connection is the fd itself: kept
        uint64_t saved;
        lock(&saved);
        if (c.t->fd == c.fd && c.t->sock == c.sock) c.t->fd = 0;
        unlock(&saved);
        rt_close(c.sock);
        rt_munmap(c.stage, MB_STAGE_SIZE);
      }
      return r;
    }
    case BINDER_ENABLE_ONEWAY_SPAM_DETECTION:
      return 0;
    default:  // freezing, node debug info, extended errors, idle timeouts...
      return -EINVAL;
  }
}

RT_NOSSP long rt_binder_mmap(const long a[6]) {
  struct conn c;
  long r = get_conn(a[4], &c);
  if (r == 0) return SYS(__NR_mmap, a[0], a[1], a[2], a[3], a[4], a[5]);
  if (r < 0) return r;
  if (a[2] & PROT_WRITE) return -EPERM;
  if (c.memfd) return -EBUSY;
  size_t len = (size_t)a[1];
  if (!len) return -EINVAL;
  long mfd = SYS(__NR_memfd_create, "mos-binder-buffer", MFD_CLOEXEC, 0, 0, 0, 0);
  if (mfd < 0) return mfd;
  long fd = SYS(__NR_fcntl, mfd, F_DUPFD_CLOEXEC, rt_fd_base, 0, 0, 0);
  rt_close(mfd);
  if (fd < 0) return fd;
  if (fd >= rt_fd_base + RT_FD_SPAN) {
    rt_close(fd);
    return -EMFILE;
  }
  r = SYS(__NR_ftruncate, fd, len, 0, 0, 0, 0);
  long addr = r ? r : rt_mmap((void *)a[0], len, PROT_READ, MAP_SHARED | (a[3] & (MAP_FIXED | MAP_FIXED_NOREPLACE)), fd, 0);
  if (rt_is_err(addr)) {
    rt_close(fd);
    return addr;
  }
  int fds[1] = {(int)fd};
  size_t size = len > (4u << 20) ? (4u << 20) : len;  // the driver's limit
  r = simple(&c, MB_MMAP, (uint64_t)addr, size, 0, fds, 1);
  uint64_t saved;
  lock(&saved);
  struct bproc *p = find_proc(c.fd);
  if (!r && p && !p->memfd)
    p->memfd = (int)fd;
  else if (!r)
    r = -EBUSY;
  unlock(&saved);
  if (r) {
    rt_munmap((void *)addr, len);
    rt_close(fd);
    return r;
  }
  return addr;
}

// Close a binder fd (lock held): the broker sees its connections close.
// The guest closed its binder fd. As the driver's flush on close wakes the
// process's threads that wait in BINDER_WRITE_READ (libbinder then finds its
// fd gone and leaves the thread pool: IPCThreadState::stopProcess, as
// bootanimation does when it ends), shut each connection down before closing
// it: a thread blocked reading its socket wakes (end of file: -EIO), where a
// close alone would leave it asleep, and the process with it.
RT_NOSSP static void drop_proc(struct bproc *p) {
  for (int i = 0; i < MAX_THREAD; i++) {
    struct bthread *t = &threads[i];
    if (t->fd != p->fd) continue;
    SYS(__NR_shutdown, t->sock, SHUT_RDWR, 0, 0, 0, 0);
    if (t->sock != t->fd) rt_close(t->sock);
    rt_munmap(t->stage, MB_STAGE_SIZE);
    t->fd = 0;
  }
  if (p->memfd) rt_close(p->memfd);
  SYS(__NR_shutdown, p->fd, SHUT_RDWR, 0, 0, 0, 0);  // the opener's, if no thread entry had it
  rt_close(p->fd);
  p->fd = 0;
}

RT_NOSSP long rt_binder_close(long fd) {
  uint64_t saved;
  lock(&saved);
  struct bproc *p = find_proc(fd);
  long r = 0;
  if (p)
    drop_proc(p);
  else if (is_private(fd))
    r = -EBADF;  // not the guest's to close
  else
    r = rt_close(fd);
  unlock(&saved);
  return r;
}

#ifdef __NR_close_range
#ifndef CLOSE_RANGE_CLOEXEC
#define CLOSE_RANGE_CLOEXEC (1U << 2)
#endif
RT_NOSSP long rt_binder_close_range(unsigned long first, unsigned long last, long flags) {
  unsigned long lo = (unsigned)rt_fd_base, hi = lo + RT_FD_SPAN - 1;
  if (first > last) return -EINVAL;
  if ((flags & CLOSE_RANGE_CLOEXEC) || last < lo || first > hi)  // nothing of ours closes
    return SYS(__NR_close_range, first, last, flags, 0, 0, 0);
  long r = 0;
  if (first < lo) r = SYS(__NR_close_range, first, lo - 1, flags, 0, 0, 0);
  if (r) return r;
  if (last > hi) r = SYS(__NR_close_range, hi + 1, last, flags, 0, 0, 0);
  if (r) return r;
  unsigned long a = first > lo ? first : lo, b = last < hi ? last : hi;
  for (unsigned long fd = a; fd <= b; fd++) rt_binder_close((long)fd);
  return 0;
}
#endif

// dup2/dup3 onto an fd of the range: a binder fd is closed first (as the
// kernel would); private ones refuse.
RT_NOSSP long rt_binder_dup(long nr, const long a[6]) {
  uint64_t saved;
  lock(&saved);
  long r = 0;
  if (a[0] != a[1]) {
    struct bproc *p = find_proc(a[1]);
    if (p)
      drop_proc(p);
    else if (is_private(a[1]))
      r = -EBUSY;
  }
  unlock(&saved);
  if (r) return r;
  return SYS(nr, a[0], a[1], a[2], 0, 0, 0);
}

// After exec: the fds are gone (all are close-on-exec) and so are the
// mappings.
RT_NOSSP void rt_binder_reset(void) {
  rt_memset(procs, 0, sizeof procs);
  rt_memset(threads, 0, sizeof threads);
  table_pid = 0;
  lock_word = 0;
}
