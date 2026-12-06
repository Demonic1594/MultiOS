// The guest's credentials: the uids and gids guest programs see and set.
//
// Every guest process really runs as the host app's uid. Android userspace
// takes its own uid for real, though: servicemanager refuses services added
// by an app uid (>= 10000) and init sets the uid and groups of every service
// it starts. So the guest gets credentials of its own, kept here, starting
// as root as init does. get*id report them; set*id change them under the
// kernel's rules (kernel/sys.c), with euid 0 standing for CAP_SETUID and
// CAP_SETGID; nothing reaches the kernel. Binder reports the virtual euid
// as the sender's.
//
// They live in the process's memory, so fork copies them and exec keeps them,
// as with the kernel's credentials (minus set-id programs). They are per
// process, not per thread: the POSIX view.
//
// Not yet (M2b): capabilities, /proc/<pid>/status, file ownership, SO_PEERCRED.
//
// Runs inside the SIGSYS handler: freestanding (see rt.h).
#define _GNU_SOURCE
#include "rtlib.h"

#include <errno.h>
#include <sys/syscall.h>

#define MAX_GROUPS 64

struct ids {
  int r, e, s, fs;
};
static struct ids uid, gid;  // zero: root
static int ngroups;
static unsigned groups[MAX_GROUPS];

RT_NOSSP int rt_cred_euid(void) { return uid.e; }

RT_NOSSP static int is_one_of(int v, const struct ids *c) {
  return v == c->r || v == c->e || v == c->s;
}

// setuid/setgid: privileged sets all four, otherwise only the effective
// (and fs) id, to the real or saved one.
RT_NOSSP static long set1(struct ids *c, long v) {
  int id = (int)v;
  if (id == -1) return -EINVAL;
  if (uid.e == 0) {
    c->r = c->e = c->s = c->fs = id;
  } else if (id == c->r || id == c->s) {
    c->e = c->fs = id;
  } else {
    return -EPERM;
  }
  return 0;
}

RT_NOSSP static long setre(struct ids *c, long rv, long ev) {
  int r = (int)rv, e = (int)ev, priv = uid.e == 0;
  struct ids n = *c;
  if (r != -1) {
    if (!priv && r != c->r && r != c->e) return -EPERM;
    n.r = r;
  }
  if (e != -1) {
    if (!priv && !is_one_of(e, c)) return -EPERM;
    n.e = e;
  }
  if (r != -1 || (e != -1 && e != c->r)) n.s = n.e;
  n.fs = n.e;
  *c = n;
  return 0;
}

RT_NOSSP RT_NOSSP static long setres(struct ids *c, long rv, long ev, long sv) {
  int r = (int)rv, e = (int)ev, s = (int)sv;
  if (uid.e != 0 && ((r != -1 && !is_one_of(r, c)) ||
                     (e != -1 && !is_one_of(e, c)) ||
                     (s != -1 && !is_one_of(s, c))))
    return -EPERM;
  if (r != -1) c->r = r;
  if (e != -1) c->e = e;
  if (s != -1) c->s = s;
  c->fs = c->e;
  return 0;
}

RT_NOSSP static long getres(const struct ids *c, long pr, long pe, long ps) {
  if (!pr || !pe || !ps) return -EFAULT;
  *(unsigned *)pr = (unsigned)c->r;
  *(unsigned *)pe = (unsigned)c->e;
  *(unsigned *)ps = (unsigned)c->s;
  return 0;
}

// setfsuid/setfsgid return the old id whether or not they change it.
RT_NOSSP static long setfs(struct ids *c, long v) {
  int id = (int)v, old = c->fs;
  if (id != -1 && (uid.e == 0 || is_one_of(id, c) || id == c->fs)) c->fs = id;
  return (unsigned)old;
}

RT_NOSSP long rt_cred_call(long nr, const long a[6]) {
  switch (nr) {
    case __NR_getuid: return (unsigned)uid.r;
    case __NR_geteuid: return (unsigned)uid.e;
    case __NR_getgid: return (unsigned)gid.r;
    case __NR_getegid: return (unsigned)gid.e;
    case __NR_getresuid: return getres(&uid, a[0], a[1], a[2]);
    case __NR_getresgid: return getres(&gid, a[0], a[1], a[2]);
    case __NR_setuid: {
      // Read before the change: whether we were privileged decides.
      struct ids n = uid;
      long rc = set1(&n, a[0]);
      if (!rc) uid = n;
      return rc;
    }
    case __NR_setgid: return set1(&gid, a[0]);
    case __NR_setreuid: {
      struct ids n = uid;
      long rc = setre(&n, a[0], a[1]);
      if (!rc) uid = n;
      return rc;
    }
    case __NR_setregid: return setre(&gid, a[0], a[1]);
    case __NR_setresuid: {
      struct ids n = uid;
      long rc = setres(&n, a[0], a[1], a[2]);
      if (!rc) uid = n;
      return rc;
    }
    case __NR_setresgid: return setres(&gid, a[0], a[1], a[2]);
    case __NR_setfsuid: return setfs(&uid, a[0]);
    case __NR_setfsgid: return setfs(&gid, a[0]);
    case __NR_getgroups: {
      int size = (int)a[0];
      if (size < 0) return -EINVAL;
      if (size == 0) return ngroups;
      if (size < ngroups) return -EINVAL;
      if (!a[1]) return -EFAULT;
      rt_memcpy((void *)a[1], groups, (size_t)ngroups * sizeof groups[0]);
      return ngroups;
    }
    case __NR_setgroups: {
      long size = a[0];
      if (uid.e != 0) return -EPERM;
      if (size < 0 || size > MAX_GROUPS) return -EINVAL;
      if (size && !a[1]) return -EFAULT;
      rt_memcpy(groups, (const void *)a[1], (size_t)size * sizeof groups[0]);
      ngroups = (int)size;
      return 0;
    }
  }
  return -ENOSYS;
}
