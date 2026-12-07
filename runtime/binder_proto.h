// Messages between the guest side of the binder emulation (binder.c, inside
// every guest process, called from the SIGSYS handler) and the broker
// (binderd.c, one process per VM that implements the driver's semantics).
//
// Transport: one SOCK_SEQPACKET connection per guest thread that uses binder.
// A new connection is announced on the control socket every guest process
// inherits: the guest sends one end of a fresh socketpair (and the thread's
// staging memfd) with MB_OPEN or MB_THREAD, and from then on talks over the
// other end. Bulk data never goes through the socket: the guest copies what
// it writes into its staging memfd, and the broker writes what a process
// receives straight into that process's buffer memfd (the guest's binder
// mmap). File descriptors in transactions travel as SCM_RIGHTS.
#pragma once
#include <stdint.h>

enum {
  // guest -> broker
  MB_OPEN = 1,        // control socket: new process (opened /dev/*binder); fds: conn, stage
  MB_THREAD,          // control socket: new thread of a process; fds: conn, stage
  MB_MMAP,            // a = guest address, b = size; fds: buffer memfd
  MB_WRITE_READ,      // a = write bytes staged, b = read size, c = flags; fds: BINDER_TYPE_FD objects in order
  MB_SET_MAX_THREADS, // a = count
  MB_SET_CONTEXT_MGR, // a = ptr, b = cookie, c = flags
  MB_THREAD_EXIT,
  MB_CANCEL,          // seq = the parked MB_WRITE_READ (the guest thread got a signal)
  // broker -> guest
  MB_REPLY = 0x100,   // answers the request with the same seq
  MB_WAKE,            // unsolicited: work waits for this thread (makes poll/epoll on the binder fd fire)
};

// MB_WRITE_READ flags
#define MB_NONBLOCK 1u  // the fd is O_NONBLOCK: -EAGAIN instead of waiting
#define MB_FIRST 2u     // read_consumed was 0: the reply starts with BR_NOOP

enum { MB_CTX_BINDER, MB_CTX_HWBINDER, MB_CTX_VNDBINDER, MB_NCTX };

struct mb_req {
  uint32_t op, seq;
  int32_t pid, tid, euid;
  uint32_t ctx;
  uint64_t token;          // MB_THREAD: the process, as returned for MB_OPEN
  uint64_t a, b, c;
};

struct mb_reply {
  uint32_t op, seq;
  int32_t status;          // 0 or -errno
  uint32_t nread;          // bytes of BR_* commands that follow this header
  uint32_t nfix;           // then nfix uint64 offsets into the buffer memfd: write the
                           // n-th received fd (SCM_RIGHTS, in order) there as a uint32
  uint32_t pad;
  uint64_t write_consumed; // MB_WRITE_READ: bytes of the staged write stream consumed
  uint64_t token;          // MB_OPEN: the process token
};

// The SELinux context of every guest process (binder's sender context,
// SO_PEERSEC, /proc/self/attr/current).
#define MB_SECCTX "u:r:kernel:s0"

#define MB_MAX_READ 4096   // BR_* bytes per reply
#define MB_MAX_FDS 64      // fds per transaction
#define MB_STAGE_SIZE (1u << 21)  // per-thread staging memfd (2 MB)
#define MB_MSG_MAX (sizeof(struct mb_reply) + MB_MAX_READ + MB_MAX_FDS * 8)
