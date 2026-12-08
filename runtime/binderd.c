// mos-binderd: the Android binder driver's semantics in a user process, one
// per VM. Guest processes reach it through the binder emulation in binder.c
// (see binder_proto.h for the wire protocol).
//
// The rules follow the kernel driver (drivers/android/binder.c): nodes and
// refs with the same strong/weak reference counting and BR_INCREFS/ACQUIRE/
// RELEASE/DECREFS handshake, handles allocated per process (0 = context
// manager), transaction stacks for nested synchronous calls, one-way calls
// queued per node, BR_SPAWN_LOOPER, death notifications, and failed/dead
// replies when a process or thread goes away, and the scatter-gather objects
// HIDL sends (BINDER_TYPE_PTR buffers with parent fixups, BINDER_TYPE_FDA fd
// arrays). Not done yet: security contexts, priority inheritance, freezing,
// async space accounting.
//
// It is one single-threaded event loop and never blocks: a guest thread that
// waits for work is "parked" and answered when work arrives.
#define _GNU_SOURCE
#include "binder_proto.h"
#include "rt.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/android/binder.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static FILE *logf_;
#define LOG(...)                                \
  do {                                          \
    if (logf_) {                                \
      fprintf(logf_, "binderd: " __VA_ARGS__);  \
      fputc('\n', logf_);                       \
      fflush(logf_);                            \
    }                                           \
  } while (0)

#define ALIGN8(x) (((x) + 7) & ~(size_t)7)

// ---- intrusive lists ------------------------------------------------------------
struct list {
  struct list *prev, *next;
};
static void list_init(struct list *l) { l->prev = l->next = l; }
static int list_empty(const struct list *l) { return l->next == l; }
static void list_add_tail(struct list *n, struct list *head) {
  n->prev = head->prev;
  n->next = head;
  head->prev->next = n;
  head->prev = n;
}
static void list_del_init(struct list *n) {
  n->prev->next = n->next;
  n->next->prev = n->prev;
  list_init(n);
}
#define container_of(p, T, m) ((T *)((char *)(p) - offsetof(T, m)))
#define list_for_each_safe(pos, tmp, head) \
  for (pos = (head)->next, tmp = pos->next; pos != (head); pos = tmp, tmp = pos->next)

// ---- objects --------------------------------------------------------------------
enum {
  W_TRANSACTION = 1,
  W_TRANSACTION_COMPLETE,
  W_RETURN_ERROR,
  W_NODE,
  W_DEAD_BINDER,
  W_DEAD_BINDER_AND_CLEAR,
  W_CLEAR_DEATH,
};
struct work {
  struct list entry;
  int type;
};
struct error_work {
  struct work w;
  uint32_t cmd;  // BR_OK when idle
};

#define LOOPER_REGISTERED 1
#define LOOPER_ENTERED 2
#define LOOPER_EXITED 4
#define LOOPER_INVALID 8

struct proc;
struct transaction;

struct thread {
  struct list proc_entry, waiting_entry, wake_entry;
  struct proc *proc;
  int sock, pid, tid, euid;
  const char *stage;
  int looper, need_return, process_todo;
  struct transaction *stack;
  struct list todo;
  struct error_work return_error, reply_error;
  // a parked MB_WRITE_READ
  int parked;
  uint32_t park_seq, park_flags;
  size_t park_read_size;
  uint64_t park_write_consumed;
  int wake_sent;
  int scheduled;
};

struct node {
  struct list proc_entry;  // owner's nodes, or dead_nodes
  struct work work;        // W_NODE
  struct proc *proc;       // NULL once the owner is gone
  uint64_t ptr, cookie, id;
  int internal_strong_refs, local_strong_refs, local_weak_refs, tmp_refs;
  int has_strong_ref, pending_strong_ref, has_weak_ref, pending_weak_ref;
  int has_async_transaction, accept_fds;
  int txn_security_ctx;  // FLAT_BINDER_FLAG_TXN_SECURITY_CTX: its transactions carry the sender's context
  struct list async_todo;
  struct list refs;
};

struct death {
  struct work work;
  uint64_t cookie;
};

struct ref {
  struct list node_entry, proc_entry;  // proc_entry: kept sorted by desc
  struct proc *proc;
  struct node *node;
  uint32_t desc;
  int strong, weak;
  struct death *death;
};

struct buffer {
  struct list entry;  // proc's buffers, sorted by offset
  size_t off, size, data_size, offsets_size;
  struct transaction *transaction;
  struct node *target_node;
  int async, allow_user_free;
};

struct transaction {
  struct work work;
  struct thread *from;  // synchronous sender
  struct transaction *from_parent, *to_parent;
  struct proc *to_proc;
  struct thread *to_thread;
  struct buffer *buffer;
  uint32_t code, flags;
  int sender_euid, sender_pid, need_reply;
  uint64_t security_ctx;  // the sender's context in the target's buffer (BR_TRANSACTION_SEC_CTX), or 0
  int nfds;
  int fds[MB_MAX_FDS];
  uint64_t fd_offs[MB_MAX_FDS];  // where in the target's buffer memfd each fd goes
};

struct proc {
  struct list entry, wake_entry;
  int ctx, pid, dead, scheduled;
  uint64_t token;
  struct thread *primary;  // the opener's connection: the guest's binder fd
  int memfd;
  char *area;
  uint64_t ubase;
  size_t size;
  struct list buffers, threads, nodes, refs;
  struct list todo, waiting_threads, delivered_death;
  int max_threads, requested_threads, requested_threads_started;
};

static struct list procs, dead_nodes, wake_threads, wake_procs;
static struct node *ctx_mgr[MB_NCTX];
static uint64_t next_token = 1, next_node_id = 1;
static int epfd;

// ---- work queues ------------------------------------------------------------------
static void enqueue(struct work *w, struct list *l) { list_add_tail(&w->entry, l); }
static void dequeue(struct work *w) {
  if (!list_empty(&w->entry)) list_del_init(&w->entry);
}
static void schedule_thread(struct thread *t) {
  if (!t->scheduled) {
    t->scheduled = 1;
    list_add_tail(&t->wake_entry, &wake_threads);
  }
}
static void schedule_proc(struct proc *p) {
  if (!p->scheduled) {
    p->scheduled = 1;
    list_add_tail(&p->wake_entry, &wake_procs);
  }
}
// Work for a thread: wakes it.
static void enqueue_thread_work(struct thread *t, struct work *w) {
  enqueue(w, &t->todo);
  t->process_todo = 1;
  schedule_thread(t);
}
// Work for a thread that it picks up on its next read, without waking it.
static void enqueue_deferred_thread_work(struct thread *t, struct work *w) { enqueue(w, &t->todo); }

static int available_for_proc_work(struct thread *t) {
  return !t->stack && list_empty(&t->todo) && (t->looper & (LOOPER_ENTERED | LOOPER_REGISTERED));
}
static int has_work(struct thread *t, int do_proc) {
  return t->process_todo || t->need_return || (do_proc && !list_empty(&t->proc->todo));
}

// ---- nodes and refs ----------------------------------------------------------------
static struct node *get_node(struct proc *p, uint64_t ptr) {
  struct list *pos, *tmp;
  list_for_each_safe(pos, tmp, &p->nodes) {
    struct node *n = container_of(pos, struct node, proc_entry);
    if (n->ptr == ptr) return n;
  }
  return NULL;
}

static struct node *new_node(struct proc *p, uint64_t ptr, uint64_t cookie, uint32_t flags) {
  struct node *n = calloc(1, sizeof *n);
  if (!n) return NULL;
  n->proc = p;
  n->ptr = ptr;
  n->cookie = cookie;
  n->id = next_node_id++;
  n->accept_fds = !!(flags & FLAT_BINDER_FLAG_ACCEPTS_FDS);
  n->txn_security_ctx = !!(flags & FLAT_BINDER_FLAG_TXN_SECURITY_CTX);
  n->work.type = W_NODE;
  list_init(&n->work.entry);
  list_init(&n->async_todo);
  list_init(&n->refs);
  list_add_tail(&n->proc_entry, &p->nodes);
  return n;
}

static void free_node(struct node *n) {
  dequeue(&n->work);
  list_del_init(&n->proc_entry);
  free(n);
}

// binder_inc_node_nilocked. target: the thread whose todo gets the node work
// (the sender of the object), or NULL.
static int inc_node(struct node *n, int strong, int internal, struct thread *target) {
  if (strong) {
    if (internal) {
      if (!target && n->internal_strong_refs == 0 &&
          !(n->proc && n == ctx_mgr[n->proc->ctx] && n->has_strong_ref)) {
        LOG("invalid inc strong node %llu", (unsigned long long)n->id);
        return -EINVAL;
      }
      n->internal_strong_refs++;
    } else {
      n->local_strong_refs++;
    }
    if (!n->has_strong_ref && target) {
      dequeue(&n->work);
      enqueue_deferred_thread_work(target, &n->work);
    }
  } else {
    if (!internal) n->local_weak_refs++;
    if (!n->has_weak_ref && list_empty(&n->work.entry)) {
      if (!target) {
        LOG("invalid inc weak node %llu", (unsigned long long)n->id);
        return -EINVAL;
      }
      enqueue(&n->work, &target->todo);
    }
  }
  return 0;
}

// binder_dec_node_nilocked. Returns 1 if the node should be freed.
static int dec_node(struct node *n, int strong, int internal) {
  struct proc *p = n->proc;
  if (strong) {
    if (internal)
      n->internal_strong_refs--;
    else
      n->local_strong_refs--;
    if (n->local_strong_refs || n->internal_strong_refs) return 0;
  } else {
    if (!internal) n->local_weak_refs--;
    if (n->local_weak_refs || n->tmp_refs || !list_empty(&n->refs)) return 0;
  }
  if (p && (n->has_strong_ref || n->has_weak_ref)) {
    if (list_empty(&n->work.entry)) {
      enqueue(&n->work, &p->todo);
      schedule_proc(p);
    }
  } else if (list_empty(&n->refs) && !n->local_strong_refs && !n->local_weak_refs && !n->tmp_refs) {
    return 1;
  }
  return 0;
}

static void dec_node_and_free(struct node *n, int strong, int internal) {
  if (dec_node(n, strong, internal)) free_node(n);
}

static struct ref *get_ref(struct proc *p, uint32_t desc, int need_strong) {
  struct list *pos, *tmp;
  list_for_each_safe(pos, tmp, &p->refs) {
    struct ref *r = container_of(pos, struct ref, proc_entry);
    if (r->desc == desc) {
      if (need_strong && r->strong == 0) {
        LOG("%d: weak ref %u used as strong", p->pid, desc);
        return NULL;
      }
      return r;
    }
  }
  return NULL;
}

static struct ref *get_ref_for_node(struct proc *p, struct node *n) {
  struct list *pos, *tmp;
  list_for_each_safe(pos, tmp, &p->refs) {
    struct ref *r = container_of(pos, struct ref, proc_entry);
    if (r->node == n) return r;
  }
  struct ref *r = calloc(1, sizeof *r);
  if (!r) return NULL;
  r->proc = p;
  r->node = n;
  // Lowest free handle: 0 is the context manager's, the rest start at 1.
  r->desc = (n == ctx_mgr[p->ctx]) ? 0 : 1;
  struct list *at = &p->refs;
  list_for_each_safe(pos, tmp, &p->refs) {
    struct ref *o = container_of(pos, struct ref, proc_entry);
    if (o->desc < r->desc) continue;
    if (o->desc > r->desc) {
      at = pos;
      break;
    }
    r->desc = o->desc + 1;
  }
  list_add_tail(&r->proc_entry, at);  // before `at`: keeps the list sorted
  list_add_tail(&r->node_entry, &n->refs);
  return r;
}

static int inc_ref(struct ref *r, int strong, struct thread *target) {
  int ret = 0;
  if (strong) {
    if (r->strong == 0) ret = inc_node(r->node, 1, 1, target);
    if (!ret) r->strong++;
  } else {
    if (r->weak == 0) ret = inc_node(r->node, 0, 1, target);
    if (!ret) r->weak++;
  }
  return ret;
}

static void free_ref(struct ref *r) {
  list_del_init(&r->proc_entry);
  if (r->death) {
    dequeue(&r->death->work);
    free(r->death);
  }
  free(r);
}

// binder_cleanup_ref_olocked + binder_free_ref
static void cleanup_ref(struct ref *r) {
  struct node *n = r->node;
  if (r->strong) dec_node(n, 1, 1);  // refs still listed: cannot free here
  list_del_init(&r->node_entry);
  int del = dec_node(n, 0, 1);
  free_ref(r);
  if (del) free_node(n);
}

// Returns 1 if the ref was freed.
static int dec_ref(struct ref *r, int strong) {
  if (strong) {
    if (r->strong == 0) {
      LOG("%d: invalid dec strong ref %u", r->proc->pid, r->desc);
      return 0;
    }
    if (--r->strong == 0) dec_node_and_free(r->node, 1, 1);
  } else {
    if (r->weak == 0) {
      LOG("%d: invalid dec weak ref %u", r->proc->pid, r->desc);
      return 0;
    }
    r->weak--;
  }
  if (r->strong == 0 && r->weak == 0) {
    cleanup_ref(r);
    return 1;
  }
  return 0;
}

static int inc_ref_for_node(struct proc *p, struct node *n, int strong, struct thread *target, uint32_t *desc) {
  struct ref *r = get_ref_for_node(p, n);
  if (!r) return -ENOMEM;
  int ret = inc_ref(r, strong, target);
  if (desc) *desc = r->desc;
  if (ret && r->strong == 0 && r->weak == 0) cleanup_ref(r);
  return ret;
}

// ---- buffers ------------------------------------------------------------------------
static struct buffer *alloc_buffer(struct proc *p, size_t data_size, size_t offsets_size, size_t extra,
                                   int async) {
  if (!p->area) return NULL;
  if (data_size > p->size || offsets_size > p->size || extra > p->size) return NULL;
  size_t size = ALIGN8(data_size) + ALIGN8(offsets_size) + ALIGN8(extra);
  if (size < 8) size = 8;
  if (size > p->size) return NULL;
  size_t at = 0;
  struct list *pos, *tmp, *before = &p->buffers;
  list_for_each_safe(pos, tmp, &p->buffers) {
    struct buffer *b = container_of(pos, struct buffer, entry);
    if (b->off >= at + size) {
      before = pos;
      break;
    }
    at = b->off + b->size;
  }
  if (before == &p->buffers && at + size > p->size) return NULL;
  struct buffer *b = calloc(1, sizeof *b);
  if (!b) return NULL;
  b->off = at;
  b->size = size;
  b->data_size = data_size;
  b->offsets_size = offsets_size;
  b->async = async;
  list_add_tail(&b->entry, before);
  return b;
}

static struct buffer *find_buffer(struct proc *p, uint64_t uaddr) {
  if (uaddr < p->ubase || uaddr >= p->ubase + p->size) return NULL;
  size_t off = (size_t)(uaddr - p->ubase);
  struct list *pos, *tmp;
  list_for_each_safe(pos, tmp, &p->buffers) {
    struct buffer *b = container_of(pos, struct buffer, entry);
    if (b->off == off) return b;
  }
  return NULL;
}

static char *bdata(struct proc *p, struct buffer *b) { return p->area + b->off; }
static uint64_t *boffsets(struct proc *p, struct buffer *b) {
  return (uint64_t *)(p->area + b->off + ALIGN8(b->data_size));
}

// binder_transaction_buffer_release: drop the references the objects in a
// buffer hold (in the receiving process's terms), up to byte `upto` of the
// offsets array.
static void release_buffer_objects(struct proc *p, struct buffer *b, size_t upto) {
  uint64_t *offs = boffsets(p, b);
  size_t n = (upto < b->offsets_size ? upto : b->offsets_size) / sizeof(uint64_t);
  for (size_t i = 0; i < n; i++) {
    uint64_t off = offs[i];
    if (off + sizeof(struct binder_object_header) > b->data_size) continue;
    struct flat_binder_object *fp = (struct flat_binder_object *)(bdata(p, b) + off);
    switch (fp->hdr.type) {
      case BINDER_TYPE_BINDER:
      case BINDER_TYPE_WEAK_BINDER: {
        struct node *nd = get_node(p, fp->binder);
        if (nd) dec_node_and_free(nd, fp->hdr.type == BINDER_TYPE_BINDER, 0);
        break;
      }
      case BINDER_TYPE_HANDLE:
      case BINDER_TYPE_WEAK_HANDLE: {
        struct ref *r = get_ref(p, fp->handle, fp->hdr.type == BINDER_TYPE_HANDLE);
        if (r) dec_ref(r, fp->hdr.type == BINDER_TYPE_HANDLE);
        break;
      }
      default:
        break;  // fds belong to the receiver once delivered
    }
  }
}

static void free_buffer(struct proc *p, struct buffer *b, size_t upto) {
  release_buffer_objects(p, b, upto);
  if (b->target_node) dec_node_and_free(b->target_node, 1, 0);
  list_del_init(&b->entry);
  free(b);
}

// ---- transactions -------------------------------------------------------------------
static void close_fds(struct transaction *t) {
  for (int i = 0; i < t->nfds; i++) close(t->fds[i]);
  t->nfds = 0;
}

static void free_transaction(struct transaction *t) {
  dequeue(&t->work);
  if (t->buffer) t->buffer->transaction = NULL;
  close_fds(t);
  free(t);
}

static void pop_transaction(struct thread *t, struct transaction *tr) {
  if (t->stack == tr) t->stack = tr->from_parent;
}

// binder_send_failed_reply
static void send_failed_reply(struct transaction *t, uint32_t error) {
  for (;;) {
    struct thread *target = t->from;
    if (target) {
      pop_transaction(target, t);
      if (target->reply_error.cmd == BR_OK) {
        target->reply_error.cmd = error;
        enqueue_thread_work(target, &target->reply_error.w);
      }
      free_transaction(t);
      return;
    }
    struct transaction *next = t->from_parent;
    free_transaction(t);
    if (!next) return;
    t = next;
  }
}

static void release_work(struct list *l) {
  while (!list_empty(l)) {
    struct work *w = container_of(l->next, struct work, entry);
    dequeue(w);
    switch (w->type) {
      case W_TRANSACTION: {
        struct transaction *t = container_of(w, struct transaction, work);
        struct buffer *b = t->buffer;
        if (b && !b->async && t->to_proc && !t->to_proc->dead) {
          int sync_call = b->target_node && !(t->flags & TF_ONE_WAY);
          t->buffer = NULL;
          b->transaction = NULL;
          free_buffer(t->to_proc, b, b->offsets_size);
          if (sync_call) {
            send_failed_reply(t, BR_DEAD_REPLY);
            break;
          }
          free_transaction(t);
          break;
        }
        if (b && b->target_node && !(t->flags & TF_ONE_WAY))
          send_failed_reply(t, BR_DEAD_REPLY);
        else
          free_transaction(t);
        break;
      }
      case W_TRANSACTION_COMPLETE:
        free(w);
        break;
      case W_DEAD_BINDER_AND_CLEAR:
      case W_CLEAR_DEATH:
        free(container_of(w, struct death, work));
        break;
      default:
        break;  // errors and nodes are embedded in their owners; deaths in refs
    }
  }
}

static int thread_error(struct thread *t, uint32_t cmd) {
  if (t->return_error.cmd == BR_OK) {
    t->return_error.cmd = cmd;
    enqueue_thread_work(t, &t->return_error.w);
  }
  return 0;
}

// Copy a transaction from the sender's staging area into the target's buffer
// and translate the objects in it (binder_translate_binder/handle/fd).
// The buffer object at index `idx` of the offsets array, if it is one of the
// first `nvalid` objects (binder_validate_ptr).
static struct binder_buffer_object *valid_ptr(struct proc *tp, struct buffer *b, size_t idx, size_t nvalid) {
  if (idx >= nvalid) return NULL;
  uint64_t off = boffsets(tp, b)[idx];
  if (off + sizeof(struct binder_buffer_object) > b->data_size) return NULL;
  struct binder_buffer_object *bp = (struct binder_buffer_object *)(bdata(tp, b) + off);
  return bp->hdr.type == BINDER_TYPE_PTR ? bp : NULL;
}

// binder_validate_fixup: a fixup may only go into the buffer last fixed up or
// one of its ancestors, and fixups in one buffer must come in increasing order.
static int valid_fixup(struct proc *tp, struct buffer *b, struct binder_buffer_object *parent,
                       uint64_t fixup_offset, uint64_t *last_obj_off, uint64_t *last_min) {
  if (!*last_obj_off) return 0;  // nothing fixed up yet: no buffer to fix
  uint64_t parent_off = (uint64_t)((char *)parent - bdata(tp, b));
  uint64_t obj_off = *last_obj_off, min = *last_min;
  while (obj_off != parent_off) {
    struct binder_buffer_object *o = (struct binder_buffer_object *)(bdata(tp, b) + obj_off);
    if (!(o->flags & BINDER_BUFFER_FLAG_HAS_PARENT)) return 0;
    size_t n = b->offsets_size / sizeof(uint64_t);
    if (o->parent >= n) return 0;
    min = o->parent_offset + sizeof(uint64_t);
    obj_off = boffsets(tp, b)[o->parent];
    if (obj_off + sizeof *o > b->data_size) return 0;
  }
  return fixup_offset >= min;
}

// Copy a transaction from the sender's staging area into the target's buffer
// and translate the objects in it (binder_translate_binder/handle/fd/fd_array,
// buffer objects with binder_fixup_parent).
static int fill_buffer(struct thread *th, struct proc *tp, struct transaction *t, struct buffer *b,
                       const struct binder_transaction_data *tr, size_t extra, const int *fds, int nfds,
                       int *fdi, size_t *failed_at) {
  struct proc *p = th->proc;
  uint64_t doff = tr->data.ptr.buffer, ooff = tr->data.ptr.offsets;
  if (doff + tr->data_size > MB_STAGE_SIZE || ooff + tr->offsets_size > MB_STAGE_SIZE) return BR_FAILED_REPLY;
  memcpy(bdata(tp, b), th->stage + doff, tr->data_size);
  memcpy(boffsets(tp, b), th->stage + ooff, tr->offsets_size);
  uint64_t *offs = boffsets(tp, b);
  size_t n = tr->offsets_size / sizeof(uint64_t), min_off = 0;
  size_t sg_off = ALIGN8(tr->data_size) + ALIGN8(tr->offsets_size), sg_end = sg_off + ALIGN8(extra);
  uint64_t last_fixup_obj = 0, last_fixup_min = 0;
  for (size_t i = 0; i < n; i++) {
    *failed_at = i * sizeof(uint64_t);
    uint64_t off = offs[i];
    if (off < min_off || off % 4 || off + sizeof(struct binder_object_header) > tr->data_size) {
      LOG("%d: bad object offset %llu", p->pid, (unsigned long long)off);
      return BR_FAILED_REPLY;
    }
    struct flat_binder_object *fp = (struct flat_binder_object *)(bdata(tp, b) + off);
    switch (fp->hdr.type) {
      case BINDER_TYPE_BINDER:
      case BINDER_TYPE_WEAK_BINDER: {
        if (off + sizeof *fp > tr->data_size) return BR_FAILED_REPLY;
        struct node *nd = get_node(p, fp->binder);
        if (!nd && !(nd = new_node(p, fp->binder, fp->cookie, fp->flags))) return BR_FAILED_REPLY;
        if (nd->cookie != fp->cookie) {
          LOG("%d: node %llu cookie mismatch", p->pid, (unsigned long long)nd->id);
          return BR_FAILED_REPLY;
        }
        uint32_t desc;
        int strong = fp->hdr.type == BINDER_TYPE_BINDER;
        if (inc_ref_for_node(tp, nd, strong, th, &desc)) return BR_FAILED_REPLY;
        fp->hdr.type = strong ? BINDER_TYPE_HANDLE : BINDER_TYPE_WEAK_HANDLE;
        fp->binder = 0;
        fp->handle = desc;
        fp->cookie = 0;
        min_off = off + sizeof *fp;
        break;
      }
      case BINDER_TYPE_HANDLE:
      case BINDER_TYPE_WEAK_HANDLE: {
        if (off + sizeof *fp > tr->data_size) return BR_FAILED_REPLY;
        int strong = fp->hdr.type == BINDER_TYPE_HANDLE;
        struct ref *r = get_ref(p, fp->handle, strong);
        if (!r) {
          LOG("%d: transaction with invalid handle %u", p->pid, fp->handle);
          return BR_FAILED_REPLY;
        }
        struct node *nd = r->node;
        if (nd->proc == tp) {
          fp->hdr.type = strong ? BINDER_TYPE_BINDER : BINDER_TYPE_WEAK_BINDER;
          fp->binder = nd->ptr;
          fp->cookie = nd->cookie;
          inc_node(nd, strong, 0, NULL);
        } else {
          uint32_t desc;
          if (inc_ref_for_node(tp, nd, strong, NULL, &desc)) return BR_FAILED_REPLY;
          fp->binder = 0;
          fp->handle = desc;
          fp->cookie = 0;
        }
        min_off = off + sizeof *fp;
        break;
      }
      case BINDER_TYPE_FD: {
        struct binder_fd_object *fo = (struct binder_fd_object *)fp;
        if (off + sizeof *fo > tr->data_size || *fdi >= nfds || t->nfds >= MB_MAX_FDS) return BR_FAILED_REPLY;
        t->fds[t->nfds] = fds[*fdi];
        t->fd_offs[t->nfds] = b->off + off + offsetof(struct binder_fd_object, fd);
        t->nfds++;
        (*fdi)++;
        fo->fd = (uint32_t)-1;  // the receiver writes its own number here
        min_off = off + sizeof *fo;
        break;
      }
      case BINDER_TYPE_PTR: {  // a buffer: copied into the receiver's scatter-gather area
        struct binder_buffer_object *bp = (struct binder_buffer_object *)fp;
        if (off + sizeof *bp > tr->data_size) return BR_FAILED_REPLY;
        uint64_t src = bp->buffer, len = bp->length;
        if (len > sg_end - sg_off || ALIGN8(len) > sg_end - sg_off || src > MB_STAGE_SIZE ||
            len > MB_STAGE_SIZE - src) {
          LOG("%d: bad buffer object (%llu bytes)", p->pid, (unsigned long long)len);
          return BR_FAILED_REPLY;
        }
        memcpy(tp->area + b->off + sg_off, th->stage + src, len);
        bp->buffer = tp->ubase + b->off + sg_off;
        sg_off += ALIGN8(len);
        if (bp->flags & BINDER_BUFFER_FLAG_HAS_PARENT) {  // binder_fixup_parent
          struct binder_buffer_object *parent = valid_ptr(tp, b, bp->parent, i);
          if (!parent || !valid_fixup(tp, b, parent, bp->parent_offset, &last_fixup_obj, &last_fixup_min) ||
              parent->length < sizeof(uint64_t) || bp->parent_offset > parent->length - sizeof(uint64_t)) {
            LOG("%d: bad buffer object parent", p->pid);
            return BR_FAILED_REPLY;
          }
          uint64_t at = parent->buffer - tp->ubase + bp->parent_offset;
          memcpy(tp->area + at, &bp->buffer, sizeof bp->buffer);
        }
        last_fixup_obj = off;
        last_fixup_min = 0;
        min_off = off + sizeof *bp;
        break;
      }
      case BINDER_TYPE_FDA: {  // fds inside a buffer: the receiver writes its numbers there
        struct binder_fd_array_object *fda = (struct binder_fd_array_object *)fp;
        if (off + sizeof *fda > tr->data_size) return BR_FAILED_REPLY;
        struct binder_buffer_object *parent = valid_ptr(tp, b, fda->parent, i);
        uint64_t bytes = fda->num_fds * (uint64_t)sizeof(uint32_t);
        if (!parent || fda->num_fds > MB_MAX_FDS || fda->parent_offset > parent->length ||
            bytes > parent->length - fda->parent_offset ||
            !valid_fixup(tp, b, parent, fda->parent_offset, &last_fixup_obj, &last_fixup_min)) {
          LOG("%d: bad fd array object", p->pid);
          return BR_FAILED_REPLY;
        }
        uint64_t at = parent->buffer - tp->ubase + fda->parent_offset;
        if (at % sizeof(uint32_t)) return BR_FAILED_REPLY;
        for (uint64_t k = 0; k < fda->num_fds; k++) {
          if (*fdi >= nfds || t->nfds >= MB_MAX_FDS) return BR_FAILED_REPLY;
          uint32_t none = (uint32_t)-1;
          t->fds[t->nfds] = fds[*fdi];
          t->fd_offs[t->nfds] = at + k * sizeof(uint32_t);
          memcpy(tp->area + at + k * sizeof(uint32_t), &none, sizeof none);
          t->nfds++;
          (*fdi)++;
        }
        last_fixup_obj = (uint64_t)((char *)parent - bdata(tp, b));
        last_fixup_min = fda->parent_offset + bytes;
        min_off = off + sizeof *fda;
        break;
      }
      default:
        LOG("%d: unsupported object type %#x", p->pid, fp->hdr.type);
        return BR_FAILED_REPLY;
    }
  }
  *failed_at = tr->offsets_size;
  return 0;
}

// binder_transaction
static void transaction(struct thread *th, const struct binder_transaction_data *tr, size_t extra,
                        int reply, const int *fds, int nfds, int *fdi) {
  struct proc *p = th->proc, *tp = NULL;
  struct thread *target_thread = NULL;
  struct node *target_node = NULL;
  struct transaction *in_reply_to = NULL;
  uint32_t err = BR_FAILED_REPLY;

  if (reply) {
    in_reply_to = th->stack;
    if (!in_reply_to || in_reply_to->to_thread != th) {
      LOG("%d:%d: reply with bad transaction stack", p->pid, th->tid);
      goto fail;
    }
    th->stack = in_reply_to->to_parent;
    target_thread = in_reply_to->from;
    if (!target_thread) {
      err = BR_DEAD_REPLY;
      goto fail;
    }
    if (target_thread->stack != in_reply_to) goto fail;
    tp = target_thread->proc;
  } else {
    if (tr->target.handle) {
      struct ref *r = get_ref(p, tr->target.handle, 1);
      if (!r) {
        LOG("%d:%d: transaction to invalid handle %u", p->pid, th->tid, tr->target.handle);
        goto fail;
      }
      target_node = r->node;
    } else {
      target_node = ctx_mgr[p->ctx];
      if (!target_node) {
        err = BR_DEAD_REPLY;
        goto fail;
      }
    }
    tp = target_node->proc;
    if (!tp || tp->dead) {
      err = BR_DEAD_REPLY;
      goto fail;
    }
    if (!(tr->flags & TF_ONE_WAY) && th->stack) {
      struct transaction *tmp = th->stack;
      if (tmp->to_thread != th) goto fail;
      for (; tmp; tmp = tmp->from_parent)
        if (tmp->from && tmp->from->proc == tp) target_thread = tmp->from;
    }
  }

  struct transaction *t = calloc(1, sizeof *t);
  struct work *tcomplete = calloc(1, sizeof *tcomplete);
  if (!t || !tcomplete) {
    free(t);
    free(tcomplete);
    goto fail;
  }
  list_init(&t->work.entry);
  t->work.type = W_TRANSACTION;
  list_init(&tcomplete->entry);
  tcomplete->type = W_TRANSACTION_COMPLETE;
  t->from = (!reply && !(tr->flags & TF_ONE_WAY)) ? th : NULL;
  t->sender_euid = th->euid;
  t->sender_pid = p->pid;
  t->to_proc = tp;
  t->to_thread = target_thread;
  t->code = tr->code;
  t->flags = tr->flags;

  if (tr->offsets_size % sizeof(uint64_t)) goto fail_t;
  // The sender's security context, for a node that asks for it (servicemanager
  // and keystore2 check their callers' SELinux permissions with it): at the end
  // of the buffer, after the scatter-gather area, as the driver puts it. Every
  // guest process has the VM's one context (MB_SECCTX, as SO_PEERSEC and
  // /proc/self/attr/current say).
  static const char secctx[] = MB_SECCTX;
  size_t added = target_node && target_node->txn_security_ctx ? ALIGN8(sizeof secctx) : 0;
  t->buffer = alloc_buffer(tp, tr->data_size, tr->offsets_size, extra + added,
                           !reply && (tr->flags & TF_ONE_WAY));
  if (!t->buffer) {
    LOG("%d: no buffer space in %d for %llu bytes", p->pid, tp->pid, (unsigned long long)tr->data_size);
    goto fail_t;
  }
  t->buffer->transaction = t;
  if (target_node) {  // held until the buffer is freed
    inc_node(target_node, 1, 0, NULL);
    t->buffer->target_node = target_node;
  }
  size_t failed_at = 0;
  uint32_t e = fill_buffer(th, tp, t, t->buffer, tr, extra, fds, nfds, fdi, &failed_at);
  if (e) {
    struct buffer *b = t->buffer;
    t->buffer = NULL;
    free_buffer(tp, b, failed_at);
    err = e;
    goto fail_t;
  }
  if (added) {
    size_t at = ALIGN8(tr->data_size) + ALIGN8(tr->offsets_size) + ALIGN8(extra);
    memcpy(tp->area + t->buffer->off + at, secctx, sizeof secctx);
    t->security_ctx = tp->ubase + t->buffer->off + at;
  }

  if (reply) {
    enqueue_thread_work(th, tcomplete);
    pop_transaction(target_thread, in_reply_to);
    free_transaction(in_reply_to);
    enqueue_thread_work(target_thread, &t->work);
  } else if (!(tr->flags & TF_ONE_WAY)) {
    t->need_reply = 1;
    t->from_parent = th->stack;
    th->stack = t;
    enqueue_deferred_thread_work(th, tcomplete);
    // binder_proc_transaction
    if (!target_thread && !list_empty(&tp->waiting_threads)) {
      target_thread = container_of(tp->waiting_threads.next, struct thread, waiting_entry);
      list_del_init(&target_thread->waiting_entry);
    }
    if (target_thread)
      enqueue_thread_work(target_thread, &t->work);
    else {
      enqueue(&t->work, &tp->todo);
      schedule_proc(tp);
    }
  } else {
    enqueue_thread_work(th, tcomplete);
    if (target_node->has_async_transaction) {
      enqueue(&t->work, &target_node->async_todo);
    } else {
      target_node->has_async_transaction = 1;
      enqueue(&t->work, &tp->todo);
      schedule_proc(tp);
    }
  }
  return;

fail_t:
  close_fds(t);
  free(t);
  free(tcomplete);
fail:
  // Unused fds of this transaction are closed by the caller.
  if (in_reply_to) {
    struct work *tc = calloc(1, sizeof *tc);
    if (tc) {
      list_init(&tc->entry);
      tc->type = W_TRANSACTION_COMPLETE;
      enqueue_thread_work(th, tc);
    }
    send_failed_reply(in_reply_to, err);
  } else {
    thread_error(th, err);
  }
}

// ---- write commands (binder_thread_write) ----------------------------------------------
static void free_buffer_cmd(struct thread *th, uint64_t uaddr) {
  struct proc *p = th->proc;
  struct buffer *b = find_buffer(p, uaddr);
  if (!b || !b->allow_user_free) {
    LOG("%d:%d: BC_FREE_BUFFER of unknown buffer %#llx", p->pid, th->tid, (unsigned long long)uaddr);
    return;
  }
  if (b->transaction) {
    b->transaction->buffer = NULL;
    b->transaction = NULL;
  }
  if (b->async && b->target_node) {
    struct node *n = b->target_node;
    if (list_empty(&n->async_todo)) {
      n->has_async_transaction = 0;
    } else {
      struct work *w = container_of(n->async_todo.next, struct work, entry);
      dequeue(w);
      enqueue(w, &p->todo);
      schedule_proc(p);
    }
  }
  free_buffer(p, b, b->offsets_size);
}

static void queue_death_work(struct thread *th, struct death *d) {
  if (th->looper & (LOOPER_REGISTERED | LOOPER_ENTERED)) {
    enqueue_thread_work(th, &d->work);
  } else {
    enqueue(&d->work, &th->proc->todo);
    schedule_proc(th->proc);
  }
}

// Returns bytes of the staged stream consumed.
static size_t thread_write(struct thread *th, const char *s, size_t len, const int *fds, int nfds) {
  struct proc *p = th->proc;
  size_t pos = 0;
  int fdi = 0;
  while (pos + 4 <= len) {
    uint32_t cmd;
    memcpy(&cmd, s + pos, 4);
    size_t sz = _IOC_SIZE(cmd);
    if (pos + 4 + sz > len) break;
    const char *arg = s + pos + 4;
    switch (cmd) {
      case BC_INCREFS:
      case BC_ACQUIRE:
      case BC_RELEASE:
      case BC_DECREFS: {
        uint32_t target;
        memcpy(&target, arg, 4);
        int strong = cmd == BC_ACQUIRE || cmd == BC_RELEASE;
        int increment = cmd == BC_INCREFS || cmd == BC_ACQUIRE;
        if (target == 0 && ctx_mgr[p->ctx] && increment) {
          if (ctx_mgr[p->ctx]->proc == p) {
            LOG("%d:%d: context manager tried to acquire handle 0", p->pid, th->tid);
            break;
          }
          inc_ref_for_node(p, ctx_mgr[p->ctx], strong, NULL, NULL);
        } else {
          struct ref *r = get_ref(p, target, strong);
          if (!r) {
            LOG("%d:%d: refcount change on invalid ref %u", p->pid, th->tid, target);
            break;
          }
          if (increment)
            inc_ref(r, strong, NULL);
          else
            dec_ref(r, strong);
        }
        break;
      }
      case BC_INCREFS_DONE:
      case BC_ACQUIRE_DONE: {
        struct binder_ptr_cookie pc;
        memcpy(&pc, arg, sizeof pc);
        struct node *n = get_node(p, pc.ptr);
        if (!n || n->cookie != pc.cookie) {
          LOG("%d:%d: %s for unknown node", p->pid, th->tid, cmd == BC_ACQUIRE_DONE ? "BC_ACQUIRE_DONE" : "BC_INCREFS_DONE");
          break;
        }
        if (cmd == BC_ACQUIRE_DONE) {
          if (!n->pending_strong_ref) break;
          n->pending_strong_ref = 0;
        } else {
          if (!n->pending_weak_ref) break;
          n->pending_weak_ref = 0;
        }
        dec_node_and_free(n, cmd == BC_ACQUIRE_DONE, 0);
        break;
      }
      case BC_FREE_BUFFER: {
        uint64_t ptr;
        memcpy(&ptr, arg, 8);
        free_buffer_cmd(th, ptr);
        break;
      }
      case BC_TRANSACTION:
      case BC_REPLY:
      case BC_TRANSACTION_SG:
      case BC_REPLY_SG: {
        struct binder_transaction_data tr;
        uint64_t extra = 0;  // the _SG variants: binder_transaction_data_sg.buffers_size
        memcpy(&tr, arg, sizeof tr);
        if (cmd == BC_TRANSACTION_SG || cmd == BC_REPLY_SG) memcpy(&extra, (const char *)arg + sizeof tr, 8);
        transaction(th, &tr, extra, cmd == BC_REPLY || cmd == BC_REPLY_SG, fds, nfds, &fdi);
        break;
      }
      case BC_REGISTER_LOOPER:
        if (th->looper & LOOPER_ENTERED || p->requested_threads == 0) {
          th->looper |= LOOPER_INVALID;
        } else {
          p->requested_threads--;
          p->requested_threads_started++;
        }
        th->looper |= LOOPER_REGISTERED;
        break;
      case BC_ENTER_LOOPER:
        if (th->looper & LOOPER_REGISTERED) th->looper |= LOOPER_INVALID;
        th->looper |= LOOPER_ENTERED;
        break;
      case BC_EXIT_LOOPER:
        th->looper |= LOOPER_EXITED;
        break;
      case BC_REQUEST_DEATH_NOTIFICATION:
      case BC_CLEAR_DEATH_NOTIFICATION: {
        struct binder_handle_cookie hc;
        memcpy(&hc, arg, sizeof hc);
        struct ref *r = get_ref(p, hc.handle, 0);
        if (!r) {
          LOG("%d:%d: death notification for invalid ref %u", p->pid, th->tid, hc.handle);
          break;
        }
        if (cmd == BC_REQUEST_DEATH_NOTIFICATION) {
          if (r->death) break;
          struct death *d = calloc(1, sizeof *d);
          if (!d) break;
          list_init(&d->work.entry);
          d->cookie = hc.cookie;
          r->death = d;
          if (!r->node->proc) {
            d->work.type = W_DEAD_BINDER;
            queue_death_work(th, d);
          }
        } else {
          struct death *d = r->death;
          if (!d || d->cookie != hc.cookie) break;
          r->death = NULL;
          if (list_empty(&d->work.entry)) {
            d->work.type = W_CLEAR_DEATH;
            queue_death_work(th, d);
          } else {
            d->work.type = W_DEAD_BINDER_AND_CLEAR;
          }
        }
        break;
      }
      case BC_DEAD_BINDER_DONE: {
        uint64_t cookie;
        memcpy(&cookie, arg, 8);
        struct list *pos, *tmp;
        list_for_each_safe(pos, tmp, &p->delivered_death) {
          struct death *d = container_of(pos, struct death, work.entry);
          if (d->cookie != cookie) continue;
          dequeue(&d->work);
          if (d->work.type == W_DEAD_BINDER_AND_CLEAR) {
            d->work.type = W_CLEAR_DEATH;
            queue_death_work(th, d);
          }
          break;
        }
        break;
      }
      default:
        LOG("%d:%d: unknown command %#x", p->pid, th->tid, cmd);
        return pos;
    }
    pos += 4 + sz;
  }
  // fds of transactions that failed before taking them
  for (; fdi < nfds; fdi++) close(fds[fdi]);
  return pos;
}

// ---- reading (binder_thread_read) ----------------------------------------------------------
struct readout {
  char buf[MB_MAX_READ];
  size_t len, cap;
  int nfds;
  int fds[MB_MAX_FDS];
  uint64_t fixes[MB_MAX_FDS];
};

static void put32(struct readout *o, uint32_t v) {
  memcpy(o->buf + o->len, &v, 4);
  o->len += 4;
}
static void put64(struct readout *o, uint64_t v) {
  memcpy(o->buf + o->len, &v, 8);
  o->len += 8;
}

// Fill o with work for th. Returns 0 if there was nothing to report (the
// caller keeps the thread waiting).
static int thread_read(struct thread *th, struct readout *o, int first) {
  struct proc *p = th->proc;
  int do_proc = available_for_proc_work(th);
  o->len = 0;
  o->nfds = 0;
  if (first && o->cap >= 4) put32(o, BR_NOOP);
  size_t start = o->len;
  for (;;) {
    struct list *l;
    if (!list_empty(&th->todo))
      l = &th->todo;
    else if (do_proc && !list_empty(&p->todo))
      l = &p->todo;
    else
      break;
    if (o->cap < o->len + sizeof(struct binder_transaction_data_secctx) + 4) break;
    struct work *w = container_of(l->next, struct work, entry);
    dequeue(w);
    struct transaction *t = NULL;
    switch (w->type) {
      case W_TRANSACTION:
        t = container_of(w, struct transaction, work);
        break;
      case W_RETURN_ERROR: {
        struct error_work *e = container_of(w, struct error_work, w);
        put32(o, e->cmd);
        e->cmd = BR_OK;
        continue;
      }
      case W_TRANSACTION_COMPLETE:
        put32(o, BR_TRANSACTION_COMPLETE);
        free(w);
        continue;
      case W_NODE: {
        struct node *n = container_of(w, struct node, work);
        int strong = n->internal_strong_refs || n->local_strong_refs;
        int weak = !list_empty(&n->refs) || n->local_weak_refs || n->tmp_refs || strong;
        int had_weak = n->has_weak_ref, had_strong = n->has_strong_ref;
        uint64_t ptr = n->ptr, cookie = n->cookie;
        if (weak && !had_weak) {
          n->has_weak_ref = 1;
          n->pending_weak_ref = 1;
          n->local_weak_refs++;
        }
        if (strong && !had_strong) {
          n->has_strong_ref = 1;
          n->pending_strong_ref = 1;
          n->local_strong_refs++;
        }
        if (!strong && had_strong) n->has_strong_ref = 0;
        if (!weak && had_weak) n->has_weak_ref = 0;
        if (!weak && !strong) free_node(n);
        uint32_t cmds[4];
        int nc = 0;
        if (weak && !had_weak) cmds[nc++] = BR_INCREFS;
        if (strong && !had_strong) cmds[nc++] = BR_ACQUIRE;
        if (!strong && had_strong) cmds[nc++] = BR_RELEASE;
        if (!weak && had_weak) cmds[nc++] = BR_DECREFS;
        for (int i = 0; i < nc; i++) {
          put32(o, cmds[i]);
          put64(o, ptr);
          put64(o, cookie);
        }
        continue;
      }
      case W_DEAD_BINDER:
      case W_DEAD_BINDER_AND_CLEAR:
      case W_CLEAR_DEATH: {
        struct death *d = container_of(w, struct death, work);
        uint32_t cmd = w->type == W_CLEAR_DEATH ? BR_CLEAR_DEATH_NOTIFICATION_DONE : BR_DEAD_BINDER;
        uint64_t cookie = d->cookie;
        if (w->type == W_CLEAR_DEATH)
          free(d);
        else
          enqueue(&d->work, &p->delivered_death);
        put32(o, cmd);
        put64(o, cookie);
        if (cmd == BR_DEAD_BINDER) goto done;  // may cause transactions
        continue;
      }
      default:
        continue;
    }

    // deliver transaction t
    struct binder_transaction_data tr;
    memset(&tr, 0, sizeof tr);
    uint32_t cmd;
    struct buffer *b = t->buffer;
    if (!b) {  // its buffer went away (sender or target died)
      free_transaction(t);
      continue;
    }
    if (b->target_node) {
      tr.target.ptr = b->target_node->ptr;
      tr.cookie = b->target_node->cookie;
      cmd = t->security_ctx ? BR_TRANSACTION_SEC_CTX : BR_TRANSACTION;
    } else {
      cmd = BR_REPLY;
    }
    tr.code = t->code;
    tr.flags = t->flags;
    tr.sender_euid = (uid_t)t->sender_euid;
    tr.sender_pid = t->from ? t->from->proc->pid : 0;
    tr.data_size = b->data_size;
    tr.offsets_size = b->offsets_size;
    tr.data.ptr.buffer = p->ubase + b->off;
    tr.data.ptr.offsets = p->ubase + b->off + ALIGN8(b->data_size);
    for (int i = 0; i < t->nfds; i++) {
      o->fds[i] = t->fds[i];
      o->fixes[i] = t->fd_offs[i];
    }
    o->nfds = t->nfds;
    t->nfds = 0;  // now owned by the reply being sent
    b->allow_user_free = 1;
    put32(o, cmd);
    memcpy(o->buf + o->len, &tr, sizeof tr);
    o->len += sizeof tr;
    if (cmd == BR_TRANSACTION_SEC_CTX) {  // struct binder_transaction_data_secctx
      memcpy(o->buf + o->len, &t->security_ctx, 8);
      o->len += 8;
    }
    if (cmd != BR_REPLY && !(t->flags & TF_ONE_WAY)) {
      t->to_parent = th->stack;
      t->to_thread = th;
      th->stack = t;
    } else {
      free_transaction(t);
    }
    break;
  }
done:
  th->process_todo = !list_empty(&th->todo);
  if (o->len == start && !th->need_return) return 0;
  if (first && p->requested_threads == 0 && list_empty(&p->waiting_threads) &&
      p->requested_threads_started < p->max_threads && (th->looper & (LOOPER_REGISTERED | LOOPER_ENTERED))) {
    p->requested_threads++;
    uint32_t spawn = BR_SPAWN_LOOPER;
    memcpy(o->buf, &spawn, 4);  // over the leading BR_NOOP, as the driver does
  }
  return 1;
}

// ---- talking to the guest --------------------------------------------------------------------
static int send_msg(int sock, const void *buf, size_t len, const int *fds, int nfds) {
  struct iovec iov = {(void *)buf, len};
  struct msghdr m = {0};
  char cbuf[CMSG_SPACE(sizeof(int) * MB_MAX_FDS)];
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  if (nfds) {
    m.msg_control = cbuf;
    m.msg_controllen = CMSG_SPACE(sizeof(int) * nfds);
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int) * nfds);
    memcpy(CMSG_DATA(c), fds, sizeof(int) * nfds);
  }
  ssize_t r;
  do r = sendmsg(sock, &m, MSG_NOSIGNAL);
  while (r < 0 && errno == EINTR);
  return r < 0 ? -errno : 0;
}

static void reply(struct thread *th, uint32_t seq, int status, uint64_t wc, const struct readout *o) {
  char msg[MB_MSG_MAX];
  struct mb_reply *r = (struct mb_reply *)msg;
  memset(r, 0, sizeof *r);
  r->op = MB_REPLY;
  r->seq = seq;
  r->status = status;
  r->write_consumed = wc;
  size_t len = sizeof *r;
  if (o) {
    r->nread = (uint32_t)o->len;
    memcpy(msg + len, o->buf, o->len);
    len += o->len;
    r->nfix = (uint32_t)o->nfds;
    memcpy(msg + len, o->fixes, 8 * (size_t)o->nfds);
    len += 8 * (size_t)o->nfds;
  }
  send_msg(th->sock, msg, len, o ? o->fds : NULL, o ? o->nfds : 0);
  if (o)
    for (int i = 0; i < o->nfds; i++) close(o->fds[i]);
  th->wake_sent = 0;
  th->need_return = 0;
}

static void maybe_doorbell(struct thread *th) {
  if (th != th->proc->primary || th->parked || th->wake_sent) return;
  if (!(th->looper & (LOOPER_ENTERED | LOOPER_REGISTERED))) return;
  if (!has_work(th, available_for_proc_work(th))) return;
  struct mb_reply r;
  memset(&r, 0, sizeof r);
  r.op = MB_WAKE;
  if (send_msg(th->sock, &r, sizeof r, NULL, 0) == 0) th->wake_sent = 1;
}

static void unpark(struct thread *th) {
  th->parked = 0;
  if (!list_empty(&th->waiting_entry)) list_del_init(&th->waiting_entry);
}

// Answer a parked read if there is work for it now.
static void try_deliver(struct thread *th) {
  if (!th->parked) return;
  int do_proc = available_for_proc_work(th);
  if (!has_work(th, do_proc)) return;
  struct readout o;
  o.cap = th->park_read_size;
  unpark(th);
  if (!thread_read(th, &o, th->park_flags & MB_FIRST)) {  // nothing after all: keep waiting
    th->parked = 1;
    if (available_for_proc_work(th)) list_add_tail(&th->waiting_entry, &th->proc->waiting_threads);
    return;
  }
  reply(th, th->park_seq, 0, th->park_write_consumed, &o);
}

static void flush_wakes(void) {
  while (!list_empty(&wake_threads) || !list_empty(&wake_procs)) {
    while (!list_empty(&wake_threads)) {
      struct thread *t = container_of(wake_threads.next, struct thread, wake_entry);
      list_del_init(&t->wake_entry);
      t->scheduled = 0;
      if (t->parked)
        try_deliver(t);
      else
        maybe_doorbell(t);
    }
    while (!list_empty(&wake_procs)) {
      struct proc *p = container_of(wake_procs.next, struct proc, wake_entry);
      list_del_init(&p->wake_entry);
      p->scheduled = 0;
      if (list_empty(&p->todo)) continue;
      if (!list_empty(&p->waiting_threads)) {
        try_deliver(container_of(p->waiting_threads.next, struct thread, waiting_entry));
      } else if (p->primary) {
        maybe_doorbell(p->primary);
      }
    }
  }
}

// ---- process and thread lifetime ----------------------------------------------------------------
static struct thread *new_thread(struct proc *p, int sock, const char *stage, int pid, int tid) {
  struct thread *t = calloc(1, sizeof *t);
  if (!t) return NULL;
  t->proc = p;
  t->sock = sock;
  t->stage = stage;
  t->pid = pid;
  t->tid = tid;
  t->need_return = 1;
  list_init(&t->waiting_entry);
  list_init(&t->wake_entry);
  list_init(&t->todo);
  list_init(&t->return_error.w.entry);
  list_init(&t->reply_error.w.entry);
  t->return_error.w.type = t->reply_error.w.type = W_RETURN_ERROR;
  t->return_error.cmd = t->reply_error.cmd = BR_OK;
  list_add_tail(&t->proc_entry, &p->threads);
  struct epoll_event ev = {.events = EPOLLIN, .data.ptr = t};
  epoll_ctl(epfd, EPOLL_CTL_ADD, sock, &ev);
  return t;
}

// binder_thread_release: fail what this thread was in the middle of.
static void thread_release(struct thread *th) {
  unpark(th);
  if (th->scheduled) {
    list_del_init(&th->wake_entry);
    th->scheduled = 0;
  }
  struct transaction *t = th->stack, *send_reply = NULL;
  while (t) {
    if (t->to_thread == th) {
      send_reply = t;
      t->to_proc = NULL;
      t->to_thread = NULL;
      if (t->buffer) {
        t->buffer->transaction = NULL;
        t->buffer = NULL;
      }
      t = t->to_parent;
    } else if (t->from == th) {
      t->from = NULL;
      t = t->from_parent;
    } else {
      break;
    }
  }
  th->stack = NULL;
  if (send_reply) send_failed_reply(send_reply, BR_DEAD_REPLY);
  dequeue(&th->return_error.w);
  dequeue(&th->reply_error.w);
  release_work(&th->todo);
}

static void free_thread(struct thread *th) {
  thread_release(th);
  epoll_ctl(epfd, EPOLL_CTL_DEL, th->sock, NULL);
  close(th->sock);
  if (th->stage) munmap((void *)th->stage, MB_STAGE_SIZE);
  list_del_init(&th->proc_entry);
  if (th->proc->primary == th) th->proc->primary = NULL;
  free(th);
}

// binder_node_release: the owner is gone; tell everyone who asked.
static void node_release(struct node *n) {
  release_work(&n->async_todo);
  n->proc = NULL;
  dequeue(&n->work);
  list_del_init(&n->proc_entry);
  if (list_empty(&n->refs) && !n->tmp_refs) {
    free(n);
    return;
  }
  n->local_strong_refs = 0;
  n->local_weak_refs = 0;
  list_add_tail(&n->proc_entry, &dead_nodes);
  struct list *pos, *tmp;
  list_for_each_safe(pos, tmp, &n->refs) {
    struct ref *r = container_of(pos, struct ref, node_entry);
    if (!r->death || !list_empty(&r->death->work.entry)) continue;
    r->death->work.type = W_DEAD_BINDER;
    enqueue(&r->death->work, &r->proc->todo);
    schedule_proc(r->proc);
  }
}

static void proc_release(struct proc *p) {
  LOG("process %d (context %d) released", p->pid, p->ctx);
  p->dead = 1;
  if (ctx_mgr[p->ctx] && ctx_mgr[p->ctx]->proc == p) ctx_mgr[p->ctx] = NULL;
  struct list *pos, *tmp;
  list_for_each_safe(pos, tmp, &p->threads) free_thread(container_of(pos, struct thread, proc_entry));
  list_for_each_safe(pos, tmp, &p->buffers) {
    struct buffer *b = container_of(pos, struct buffer, entry);
    if (b->transaction) {
      b->transaction->buffer = NULL;
      b->transaction = NULL;
    }
    free_buffer(p, b, b->offsets_size);
  }
  list_for_each_safe(pos, tmp, &p->nodes) node_release(container_of(pos, struct node, proc_entry));
  list_for_each_safe(pos, tmp, &p->refs) cleanup_ref(container_of(pos, struct ref, proc_entry));
  release_work(&p->todo);
  while (!list_empty(&p->delivered_death)) list_del_init(p->delivered_death.next);
  if (p->area) munmap(p->area, p->size);
  if (p->memfd >= 0) close(p->memfd);
  if (p->scheduled) list_del_init(&p->wake_entry);
  list_del_init(&p->entry);
  free(p);
}

// ---- requests ----------------------------------------------------------------------------------
static const char *map_stage(int fd) {
  void *m = mmap(NULL, MB_STAGE_SIZE, PROT_READ, MAP_SHARED, fd, 0);
  close(fd);
  return m == MAP_FAILED ? NULL : m;
}

static void handle_ctl(const struct mb_req *rq, const int *fds, int nfds) {
  if (nfds < 2) {
    for (int i = 0; i < nfds; i++) close(fds[i]);
    return;
  }
  const char *stage = map_stage(fds[1]);
  if (!stage) {
    close(fds[0]);
    return;
  }
  if (rq->op == MB_OPEN) {
    struct proc *p = calloc(1, sizeof *p);
    if (!p || rq->ctx >= MB_NCTX) {
      free(p);
      munmap((void *)stage, MB_STAGE_SIZE);
      close(fds[0]);
      return;
    }
    p->ctx = (int)rq->ctx;
    p->pid = rq->pid;
    p->token = next_token++;
    p->memfd = -1;
    list_init(&p->wake_entry);
    list_init(&p->buffers);
    list_init(&p->threads);
    list_init(&p->nodes);
    list_init(&p->refs);
    list_init(&p->todo);
    list_init(&p->waiting_threads);
    list_init(&p->delivered_death);
    list_add_tail(&p->entry, &procs);
    p->primary = new_thread(p, fds[0], stage, rq->pid, rq->tid);
    p->primary->euid = rq->euid;
    struct mb_reply r;
    memset(&r, 0, sizeof r);
    r.op = MB_REPLY;
    r.seq = rq->seq;
    r.token = p->token;
    send_msg(fds[0], &r, sizeof r, NULL, 0);
    LOG("process %d opened context %d", p->pid, p->ctx);
  } else if (rq->op == MB_THREAD) {
    struct list *pos, *tmp;
    list_for_each_safe(pos, tmp, &procs) {
      struct proc *p = container_of(pos, struct proc, entry);
      if (p->token == rq->token && !p->dead) {
        struct thread *t = new_thread(p, fds[0], stage, rq->pid, rq->tid);
        if (t) t->euid = rq->euid;
        return;
      }
    }
    munmap((void *)stage, MB_STAGE_SIZE);
    close(fds[0]);  // unknown process: the guest sees the connection close
  }
}

static void handle_thread(struct thread *th, const struct mb_req *rq, const int *fds, int nfds) {
  struct proc *p = th->proc;
  th->wake_sent = 0;
  th->euid = rq->euid;
  if (th->parked && rq->op != MB_CANCEL) unpark(th);  // it gave up on that one
  switch (rq->op) {
    case MB_MMAP: {
      int status = 0;
      if (nfds < 1 || p->area) {
        status = -EBUSY;
      } else {
        void *m = mmap(NULL, rq->b, PROT_READ | PROT_WRITE, MAP_SHARED, fds[0], 0);
        if (m == MAP_FAILED) {
          status = -errno;
        } else {
          p->area = m;
          p->size = rq->b;
          p->ubase = rq->a;
          p->memfd = fds[0];
          nfds = 0;
        }
      }
      for (int i = 0; i < nfds; i++) close(fds[i]);
      reply(th, rq->seq, status, 0, NULL);
      break;
    }
    case MB_WRITE_READ: {
      size_t wlen = rq->a > MB_STAGE_SIZE ? 0 : rq->a;
      size_t wc = thread_write(th, th->stage, wlen, fds, nfds);
      if (!list_empty(&p->todo)) schedule_proc(p);  // for another thread
      if (rq->b == 0) {
        reply(th, rq->seq, 0, wc, NULL);
        break;
      }
      th->park_read_size = rq->b > MB_MAX_READ ? MB_MAX_READ : rq->b;
      th->park_seq = rq->seq;
      th->park_flags = (uint32_t)rq->c;
      th->park_write_consumed = wc;
      int do_proc = available_for_proc_work(th);
      if (has_work(th, do_proc)) {
        struct readout o;
        o.cap = th->park_read_size;
        if (thread_read(th, &o, rq->c & MB_FIRST)) {
          reply(th, rq->seq, 0, wc, &o);
          break;
        }
      }
      if (rq->c & MB_NONBLOCK) {
        reply(th, rq->seq, -EAGAIN, wc, NULL);
        break;
      }
      th->parked = 1;
      if (do_proc) list_add_tail(&th->waiting_entry, &p->waiting_threads);
      break;
    }
    case MB_SET_MAX_THREADS:
      p->max_threads = (int)rq->a;
      reply(th, rq->seq, 0, 0, NULL);
      break;
    case MB_SET_CONTEXT_MGR: {
      int status = 0;
      if (ctx_mgr[p->ctx]) {
        status = -EBUSY;
      } else {
        struct node *n = new_node(p, rq->a, rq->b, (uint32_t)rq->c);
        if (!n) {
          status = -ENOMEM;
        } else {
          n->local_weak_refs++;
          n->local_strong_refs++;
          n->has_strong_ref = 1;
          n->has_weak_ref = 1;
          ctx_mgr[p->ctx] = n;
          LOG("process %d is the context manager of context %d", p->pid, p->ctx);
        }
      }
      reply(th, rq->seq, status, 0, NULL);
      break;
    }
    case MB_THREAD_EXIT:
      thread_release(th);
      th->looper = 0;
      th->need_return = 1;
      reply(th, rq->seq, 0, 0, NULL);
      if (th != p->primary) {
        free_thread(th);
        return;
      }
      break;
    case MB_CANCEL:
      if (th->parked && th->park_seq == rq->seq) {
        unpark(th);
        reply(th, rq->seq, -EINTR, th->park_write_consumed, NULL);
      }
      break;
    default:
      for (int i = 0; i < nfds; i++) close(fds[i]);
      reply(th, rq->seq, -EINVAL, 0, NULL);
  }
  maybe_doorbell(th);
}

static int recv_msg(int sock, struct mb_req *rq, int *fds, int *nfds) {
  struct iovec iov = {rq, sizeof *rq};
  char cbuf[CMSG_SPACE(sizeof(int) * MB_MAX_FDS)];
  struct msghdr m = {0};
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  m.msg_control = cbuf;
  m.msg_controllen = sizeof cbuf;
  ssize_t r;
  do r = recvmsg(sock, &m, MSG_CMSG_CLOEXEC);
  while (r < 0 && errno == EINTR);
  *nfds = 0;
  if (r <= 0) return r < 0 ? -errno : 0;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
    int n = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
    memcpy(fds + *nfds, CMSG_DATA(c), sizeof(int) * (size_t)n);
    *nfds += n;
  }
  if ((size_t)r < sizeof *rq || (m.msg_flags & MSG_CTRUNC)) {
    for (int i = 0; i < *nfds; i++) close(fds[i]);
    *nfds = 0;
    rq->op = 0;
  }
  return (int)r;
}

// Control sockets: the one every process of the VM inherits (its closing
// means the VM is gone), and those of processes that joined the running VM
// through the listening socket (mos-run -a).
#define MAX_JOINED 64
static int joined[MAX_JOINED];

// ---- state dump (SIGUSR1, into MOS_BINDER_LOG): the kernel driver's debugfs "state" ----------
static volatile sig_atomic_t dump_wanted;
static void on_usr1(int sig) {
  (void)sig;
  dump_wanted = 1;
}
static int count_list(const struct list *l) {
  int n = 0;
  for (const struct list *e = l->next; e != l; e = e->next) n++;
  return n;
}
static void dump_work(const char *what, const struct list *l) {
  for (const struct list *e = l->next; e != l; e = e->next) {
    const struct work *w = container_of(e, struct work, entry);
    if (w->type == W_TRANSACTION) {
      const struct transaction *t = container_of(w, struct transaction, work);
      LOG("      %s: transaction code %u flags %#x from %d:%d need_reply %d", what, t->code, t->flags,
          t->from ? t->from->pid : t->sender_pid, t->from ? t->from->tid : 0, t->need_reply);
    } else {
      LOG("      %s: work type %d", what, w->type);
    }
  }
}
static void dump_state(void) {
  LOG("---- state ----");
  struct list *pos, *tmp;
  list_for_each_safe(pos, tmp, &procs) {
    struct proc *p = container_of(pos, struct proc, entry);
    LOG("proc %d ctx %d%s: todo %d, waiting threads %d, max %d requested %d started %d", p->pid, p->ctx,
        p->dead ? " dead" : "", count_list(&p->todo), count_list(&p->waiting_threads), p->max_threads,
        p->requested_threads, p->requested_threads_started);
    dump_work("proc todo", &p->todo);
    struct list *tp, *tt;
    list_for_each_safe(tp, tt, &p->threads) {
      struct thread *th = container_of(tp, struct thread, proc_entry);
      LOG("  thread %d%s: looper %#x parked %d (flags %#x) waiting %d wake_sent %d scheduled %d process_todo %d "
          "need_return %d todo %d",
          th->tid, th == p->primary ? " (primary)" : "", th->looper, th->parked, th->park_flags,
          !list_empty(&th->waiting_entry), th->wake_sent, th->scheduled, th->process_todo, th->need_return,
          count_list(&th->todo));
      dump_work("todo", &th->todo);
      for (struct transaction *t = th->stack; t;) {
        LOG("    stack: code %u flags %#x %d:%d -> %d:%d", t->code, t->flags, t->from ? t->from->pid : 0,
            t->from ? t->from->tid : 0, t->to_thread ? t->to_thread->pid : (t->to_proc ? t->to_proc->pid : 0),
            t->to_thread ? t->to_thread->tid : 0);
        t = t->from == th ? t->from_parent : t->to_parent;
      }
    }
    struct list *np, *nt;
    list_for_each_safe(np, nt, &p->nodes) {
      struct node *nd = container_of(np, struct node, proc_entry);
      if (nd->has_async_transaction || !list_empty(&nd->async_todo))
        LOG("  node %llu: async in flight %d, queued %d", (unsigned long long)nd->id, nd->has_async_transaction,
            count_list(&nd->async_todo));
    }
  }
  LOG("---- end ----");
}

static void serve(int ctl, int lsock) {
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_usr1;  // no SA_RESTART: epoll_wait returns
  sigaction(SIGUSR1, &sa, NULL);
  list_init(&procs);
  list_init(&dead_nodes);
  list_init(&wake_threads);
  list_init(&wake_procs);
  epfd = epoll_create1(EPOLL_CLOEXEC);
  int ctl_tag = 0, listen_tag = 0;
  struct epoll_event ev = {.events = EPOLLIN, .data.ptr = &ctl_tag};
  epoll_ctl(epfd, EPOLL_CTL_ADD, ctl, &ev);
  for (int k = 0; k < MAX_JOINED; k++) joined[k] = -1;
  if (lsock >= 0) {
    ev.data.ptr = &listen_tag;
    epoll_ctl(epfd, EPOLL_CTL_ADD, lsock, &ev);
  }
  for (;;) {
    struct epoll_event evs[32];
    int n = epoll_wait(epfd, evs, 32, -1);
    if (dump_wanted) {
      dump_wanted = 0;
      dump_state();
    }
    if (n < 0) {
      if (errno == EINTR) continue;
      break;
    }
    for (int i = 0; i < n; i++) {
      struct mb_req rq;
      int fds[MB_MAX_FDS + 2], nfds;
      if (evs[i].data.ptr == &ctl_tag) {
        int r = recv_msg(ctl, &rq, fds, &nfds);
        if (r == 0) {  // every guest process is gone
          LOG("control socket closed, exiting");
          return;
        }
        if (r > 0) handle_ctl(&rq, fds, nfds);
        continue;
      }
      if (evs[i].data.ptr == &listen_tag) {
        int c = accept4(lsock, NULL, NULL, SOCK_CLOEXEC);
        int k = 0;
        while (c >= 0 && k < MAX_JOINED && joined[k] >= 0) k++;
        if (c >= 0 && k < MAX_JOINED) {
          joined[k] = c;
          struct epoll_event jev = {.events = EPOLLIN, .data.ptr = &joined[k]};
          epoll_ctl(epfd, EPOLL_CTL_ADD, c, &jev);
          LOG("a process joined the VM");
        } else if (c >= 0) {
          close(c);
        }
        continue;
      }
      if ((int *)evs[i].data.ptr >= joined && (int *)evs[i].data.ptr < joined + MAX_JOINED) {
        int *j = evs[i].data.ptr;
        int r = recv_msg(*j, &rq, fds, &nfds);
        if (r == 0) {
          epoll_ctl(epfd, EPOLL_CTL_DEL, *j, NULL);
          close(*j);
          *j = -1;
        } else if (r > 0) {
          handle_ctl(&rq, fds, nfds);
        }
        continue;
      }
      struct thread *th = evs[i].data.ptr;
      int r = recv_msg(th->sock, &rq, fds, &nfds);
      if (r <= 0) {
        if (th == th->proc->primary)
          proc_release(th->proc);
        else
          free_thread(th);
        // other events in evs may name freed threads: start over
        flush_wakes();
        goto next_round;
      }
      handle_thread(th, &rq, fds, nfds);
    }
    flush_wakes();
  next_round:;
  }
}

// The listening socket processes join the VM through: DIR/binder, named via
// /proc/self/fd so the path's length doesn't matter. A leftover from an
// earlier boot is replaced.
static int listen_at(const char *dir) {
  int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  int dfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (s < 0 || dfd < 0) goto fail;
  unlinkat(dfd, "binder", 0);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "/proc/self/fd/%d/binder", dfd);
  if (bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 16)) goto fail;
  close(dfd);
  return s;
fail:
  LOG("cannot listen in %s: %s", dir, strerror(errno));
  if (s >= 0) close(s);
  if (dfd >= 0) close(dfd);
  return -1;
}

// Start the broker, detached (a grandchild, so guest processes never see it
// as their child), listening in listen_dir for processes that join the VM
// unless it is NULL. Returns the guest's end of the control socket, or
// -errno.
int rt_binderd_start(const char *listen_dir) {
  int sv[2];
  if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv)) return -errno;
  pid_t pid = fork();
  if (pid < 0) return -errno;
  if (pid == 0) {
    if (fork() != 0) _exit(0);
    prctl(PR_SET_NAME, "mos-binderd", 0, 0, 0);
    setsid();
    signal(SIGPIPE, SIG_IGN);
    const char *log = getenv("MOS_BINDER_LOG");
    int lfd = log ? open(log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600) : -1;
    int nul = open("/dev/null", O_RDWR);
    for (int fd = 0; fd < 3; fd++) dup2(nul, fd);
    int ctl = fcntl(sv[0], F_DUPFD_CLOEXEC, 3);
    int keep_log = lfd >= 0 ? fcntl(lfd, F_DUPFD_CLOEXEC, ctl + 1) : -1;
    // Hold nothing of the guest's (pipes it waits on, the other socket end).
    for (int fd = 3; fd < 4096; fd++)
      if (fd != ctl && fd != keep_log) close(fd);
    if (keep_log >= 0) logf_ = fdopen(keep_log, "a");
    serve(ctl, listen_dir ? listen_at(listen_dir) : -1);
    _exit(0);
  }
  close(sv[0]);
  int st;
  while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
  }
  return sv[1];
}
