// The guest's credentials: the uids, gids and capabilities guest programs see
// and set.
//
// Every guest process really runs as the host app's uid. Android userspace
// takes its own uid for real, though: servicemanager refuses services added
// by an app uid (>= 10000), and init sets the uid, groups and capabilities of
// every service it starts. So the guest gets credentials of its own, kept
// here, starting as root with every capability, as init does. get*id and
// capget report them; set*id, setgroups, capset and the capability prctls
// change them under the kernel's rules (kernel/sys.c, kernel/capability.c,
// security/commoncap.c): CAP_SETUID, CAP_SETGID and CAP_SETPCAP decide, root's
// capabilities follow uid changes (unless SECBIT_KEEP_CAPS) and exec. Nothing
// reaches the kernel. Binder and SO_PEERCRED report the guest's euid and egid;
// file ownership (owner.c) uses the fs ids, groups and CAP_CHOWN; operations
// an app may not do (raise rlimits, lower its nice value) succeed for a
// process with the capability (intercept.c).
//
// They live in the process's memory, so fork copies them and exec keeps them
// (adjusted as the kernel does), as with the kernel's credentials minus set-id
// programs and file capabilities. They are per process, not per thread: the
// POSIX view.
//
// /proc/<pid>/status shows them too (intercept.c): in the process itself all
// of them, in another its euid and egid as published for SO_PEERCRED.
//
// Runs inside the SIGSYS handler: freestanding (see rt.h).
#define _GNU_SOURCE
#include "rtlib.h"

#include <errno.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#define MAX_GROUPS 64

#define CAP_CHOWN_ 0
#define CAP_SETGID_ 6
#define CAP_SETUID_ 7
#define CAP_SETPCAP_ 8
#define CAP_LAST 40
#define CAP_ALL ((1ULL << (CAP_LAST + 1)) - 1)
#define BIT(c) (1ULL << (c))
// The capabilities an fsuid change to or from 0 adds or drops (CAP_FS_MASK).
#define CAP_FS (BIT(0) | BIT(1) | BIT(2) | BIT(3) | BIT(4) | BIT(9) | BIT(27) | BIT(32))

#define SECBIT_NOROOT_ (1u << 0)
#define SECBIT_NO_SETUID_FIXUP_ (1u << 2)
#define SECBIT_KEEP_CAPS_ (1u << 4)
#define SECBIT_KEEP_CAPS_LOCKED_ (1u << 5)
#define SECBIT_NO_CAP_AMBIENT_RAISE_ (1u << 6)
#define SECURE_ALL_BITS 0x55u
#define SECURE_ALL_LOCKS 0xaau

struct ids {
  int r, e, s, fs;
};
static struct ids uid, gid;  // zero: root
static int ngroups;
static unsigned groups[MAX_GROUPS];
static uint64_t cap_eff = CAP_ALL, cap_prm = CAP_ALL, cap_inh, cap_bnd = CAP_ALL, cap_amb;
static unsigned securebits;

RT_NOSSP int rt_cred_euid(void) { return uid.e; }
RT_NOSSP int rt_cred_fsuid(void) { return uid.fs; }
RT_NOSSP int rt_cred_fsgid(void) { return gid.fs; }
RT_NOSSP int rt_cred_capable(int cap) { return (cap_eff >> cap) & 1; }
RT_NOSSP int rt_cred_in_group(unsigned g) {
  if (g == (unsigned)gid.fs) return 1;
  for (int i = 0; i < ngroups; i++)
    if (groups[i] == g) return 1;
  return 0;
}

// For /proc/self/status: real, effective, saved and fs ids; the groups; the
// inheritable, permitted, effective, bounding and ambient capabilities.
RT_NOSSP void rt_cred_status(int u[4], int g[4], const unsigned **grp, int *ngrp, uint64_t cap[5]) {
  u[0] = uid.r, u[1] = uid.e, u[2] = uid.s, u[3] = uid.fs;
  g[0] = gid.r, g[1] = gid.e, g[2] = gid.s, g[3] = gid.fs;
  *grp = groups;
  *ngrp = ngroups;
  cap[0] = cap_inh, cap[1] = cap_prm, cap[2] = cap_eff, cap[3] = cap_bnd, cap[4] = cap_amb;
}

RT_NOSSP static void publish(void) {
  rt_vm_publish_cred(rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0), (unsigned)uid.e, (unsigned)gid.e);
}

RT_NOSSP static int is_one_of(int v, const struct ids *c) {
  return v == c->r || v == c->e || v == c->s;
}

// Root's capabilities after a uid change (cap_emulate_setxuid), and the fs
// capabilities after an fsuid change.
RT_NOSSP static void uid_changed(struct ids old) {
  if (securebits & SECBIT_NO_SETUID_FIXUP_) return;
  int was_root = old.r == 0 || old.e == 0 || old.s == 0;
  int is_root = uid.r == 0 || uid.e == 0 || uid.s == 0;
  if (was_root && !is_root) {
    if (!(securebits & SECBIT_KEEP_CAPS_)) cap_prm = cap_eff = 0;
    cap_amb = 0;
  }
  if (old.e == 0 && uid.e != 0) cap_eff = 0;
  if (old.e != 0 && uid.e == 0) cap_eff = cap_prm;
  if (old.fs == 0 && uid.fs != 0) cap_eff &= ~CAP_FS;
  if (old.fs != 0 && uid.fs == 0) cap_eff |= cap_prm & CAP_FS;
}

// setuid/setgid: privileged sets all four, otherwise only the effective
// (and fs) id, to the real or saved one.
RT_NOSSP static long set1(struct ids *c, long v, int priv) {
  int id = (int)v;
  if (id == -1) return -EINVAL;
  if (priv) {
    c->r = c->e = c->s = c->fs = id;
  } else if (id == c->r || id == c->s) {
    c->e = c->fs = id;
  } else {
    return -EPERM;
  }
  return 0;
}

RT_NOSSP static long setre(struct ids *c, long rv, long ev, int priv) {
  int r = (int)rv, e = (int)ev;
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

RT_NOSSP static long setres(struct ids *c, long rv, long ev, long sv, int priv) {
  int r = (int)rv, e = (int)ev, s = (int)sv;
  if (!priv && ((r != -1 && !is_one_of(r, c)) ||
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
RT_NOSSP static long setfs(struct ids *c, long v, int priv) {
  int id = (int)v, old = c->fs;
  if (id != -1 && (priv || is_one_of(id, c) || id == c->fs)) c->fs = id;
  return (unsigned)old;
}

// A uid call on a copy, committed (with the capability fixup) if it succeeds.
#define UID_CALL(expr)                                \
  do {                                                \
    struct ids old = uid, n = uid;                    \
    struct ids *c = &n;                               \
    long rc_ = (expr);                                \
    if (rc_ >= 0) {                                   \
      uid = n;                                        \
      uid_changed(old);                               \
      publish();                                      \
    }                                                 \
    return rc_;                                       \
  } while (0)
#define GID_CALL(expr)                                \
  do {                                                \
    struct ids *c = &gid;                             \
    long rc_ = (expr);                                \
    if (rc_ >= 0) publish();                          \
    return rc_;                                       \
  } while (0)

// ---- capabilities ---------------------------------------------------------------
#define CAP_V1 0x19980330u
#define CAP_V2 0x20071026u
#define CAP_V3 0x20080522u
struct cap_hdr {
  uint32_t version;
  int pid;
};
struct cap_data {
  uint32_t effective, permitted, inheritable;
};

// How many cap_data structs the header's version uses, or -EINVAL (with the
// version we speak written back, as the kernel does).
RT_NOSSP static int cap_words(struct cap_hdr *h) {
  if (h->version == CAP_V1) return 1;
  if (h->version == CAP_V2 || h->version == CAP_V3) return 2;
  h->version = CAP_V3;
  return -EINVAL;
}

RT_NOSSP static long capget_(long hp, long dp) {
  struct cap_hdr *h = (struct cap_hdr *)hp;
  if (!h) return -EFAULT;
  int n = cap_words(h);
  if (n < 0) return dp ? n : 0;
  if (h->pid < 0) return -EINVAL;
  if (!dp) return 0;
  struct cap_data *d = (struct cap_data *)dp;  // another process's: ours stand in
  for (int i = 0; i < n; i++) {
    d[i].effective = (uint32_t)(cap_eff >> (32 * i));
    d[i].permitted = (uint32_t)(cap_prm >> (32 * i));
    d[i].inheritable = (uint32_t)(cap_inh >> (32 * i));
  }
  return 0;
}

RT_NOSSP static long capset_(long hp, long dp) {
  struct cap_hdr *h = (struct cap_hdr *)hp;
  if (!h) return -EFAULT;
  int n = cap_words(h);
  if (n < 0) return n;
  if (h->pid && rt_host_pid(h->pid) != rt_syscall(__NR_getpid, 0, 0, 0, 0, 0, 0)) return -EPERM;
  if (!dp) return -EFAULT;
  const struct cap_data *d = (const struct cap_data *)dp;
  uint64_t eff = 0, prm = 0, inh = 0;
  for (int i = 0; i < n; i++) {
    eff |= (uint64_t)d[i].effective << (32 * i);
    prm |= (uint64_t)d[i].permitted << (32 * i);
    inh |= (uint64_t)d[i].inheritable << (32 * i);
  }
  eff &= CAP_ALL, prm &= CAP_ALL, inh &= CAP_ALL;
  if (!rt_cred_capable(CAP_SETPCAP_) && (inh & ~(cap_inh | cap_prm))) return -EPERM;
  if ((inh & ~(cap_inh | cap_bnd)) || (prm & ~cap_prm) || (eff & ~prm)) return -EPERM;
  cap_eff = eff, cap_prm = prm, cap_inh = inh;
  cap_amb &= prm & inh;
  return 0;
}

// The capability prctls (the filter traps only these options).
RT_NOSSP static long prctl_(const long a[6]) {
  unsigned long arg = (unsigned long)a[1];
  switch (a[0]) {
    case PR_CAPBSET_READ:
      return arg > CAP_LAST ? -EINVAL : (long)((cap_bnd >> arg) & 1);
    case PR_CAPBSET_DROP:
      if (!rt_cred_capable(CAP_SETPCAP_)) return -EPERM;
      if (arg > CAP_LAST) return -EINVAL;
      cap_bnd &= ~BIT(arg);
      return 0;
    case PR_GET_KEEPCAPS:
      return (securebits & SECBIT_KEEP_CAPS_) ? 1 : 0;
    case PR_SET_KEEPCAPS:
      if (arg > 1) return -EINVAL;
      if (securebits & SECBIT_KEEP_CAPS_LOCKED_) return -EPERM;
      securebits = arg ? securebits | SECBIT_KEEP_CAPS_ : securebits & ~SECBIT_KEEP_CAPS_;
      return 0;
    case PR_GET_SECUREBITS:
      return securebits;
    case PR_SET_SECUREBITS:
      if ((((securebits & SECURE_ALL_LOCKS) >> 1) & (securebits ^ arg)) ||
          (securebits & SECURE_ALL_LOCKS & ~arg) || (arg & ~(SECURE_ALL_LOCKS | SECURE_ALL_BITS)) ||
          !rt_cred_capable(CAP_SETPCAP_))
        return -EPERM;
      securebits = (unsigned)arg;
      return 0;
    case PR_CAP_AMBIENT: {
      unsigned long cap = (unsigned long)a[2];
      if (arg == PR_CAP_AMBIENT_CLEAR_ALL) {
        cap_amb = 0;
        return 0;
      }
      if (cap > CAP_LAST) return -EINVAL;
      if (arg == PR_CAP_AMBIENT_IS_SET) return (long)((cap_amb >> cap) & 1);
      if (arg == PR_CAP_AMBIENT_LOWER) {
        cap_amb &= ~BIT(cap);
        return 0;
      }
      if (arg == PR_CAP_AMBIENT_RAISE) {
        if (!(cap_prm & cap_inh & BIT(cap)) || (securebits & SECBIT_NO_CAP_AMBIENT_RAISE_)) return -EPERM;
        cap_amb |= BIT(cap);
        return 0;
      }
      return -EINVAL;
    }
  }
  return -EINVAL;
}

// exec: the capabilities a program without file capabilities gets
// (cap_bprm_creds_from_file). Root's are its inheritable and bounding sets,
// effective if its euid is 0; anyone else's are its ambient ones. The
// keep-caps flag doesn't survive exec.
RT_NOSSP void rt_cred_exec(void) {
  if (!(securebits & SECBIT_NOROOT_) && (uid.e == 0 || uid.r == 0)) {
    cap_prm = ((cap_inh | cap_bnd) | cap_amb) & CAP_ALL;
    cap_eff = uid.e == 0 ? cap_prm : cap_amb;
  } else {
    cap_prm = cap_eff = cap_amb;
  }
  securebits &= ~SECBIT_KEEP_CAPS_;
}

RT_NOSSP long rt_cred_call(long nr, const long a[6]) {
  int setuid_ok = rt_cred_capable(CAP_SETUID_), setgid_ok = rt_cred_capable(CAP_SETGID_);
  switch (nr) {
    case __NR_getuid: return (unsigned)uid.r;
    case __NR_geteuid: return (unsigned)uid.e;
    case __NR_getgid: return (unsigned)gid.r;
    case __NR_getegid: return (unsigned)gid.e;
    case __NR_getresuid: return getres(&uid, a[0], a[1], a[2]);
    case __NR_getresgid: return getres(&gid, a[0], a[1], a[2]);
    case __NR_setuid: UID_CALL(set1(c, a[0], setuid_ok));
    case __NR_setreuid: UID_CALL(setre(c, a[0], a[1], setuid_ok));
    case __NR_setresuid: UID_CALL(setres(c, a[0], a[1], a[2], setuid_ok));
    case __NR_setfsuid: UID_CALL(setfs(c, a[0], setuid_ok));
    case __NR_setgid: GID_CALL(set1(c, a[0], setgid_ok));
    case __NR_setregid: GID_CALL(setre(c, a[0], a[1], setgid_ok));
    case __NR_setresgid: GID_CALL(setres(c, a[0], a[1], a[2], setgid_ok));
    case __NR_setfsgid: GID_CALL(setfs(c, a[0], setgid_ok));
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
      if (!setgid_ok) return -EPERM;
      if (size < 0 || size > MAX_GROUPS) return -EINVAL;
      if (size && !a[1]) return -EFAULT;
      rt_memcpy(groups, (const void *)a[1], (size_t)size * sizeof groups[0]);
      ngroups = (int)size;
      publish();
      return 0;
    }
    case __NR_capget: return capget_(a[0], a[1]);
    case __NR_capset: return capset_(a[0], a[1]);
    case __NR_prctl: return prctl_(a);
  }
  return -ENOSYS;
}
