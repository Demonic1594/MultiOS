// mos-bindertest: binder calls between guest processes, through the guest's
// own libbinder (libbinder_ndk) and servicemanager. Run inside the guest
// (tests/m2.sh):
//
//   mos-bindertest serve NAME    register service NAME and serve it
//   mos-bindertest client NAME   call it; prints [PASS]/[FAIL] lines, exits 1 on failure
//   mos-bindertest creds         the guest's credentials (get/set*id); same output
//   mos-bindertest kernel DIR    what init needs from the kernel, emulated:
//                                capabilities, file owners, the signal mask, unix
//                                socket names and peer credentials, mounts, tunables;
//                                and what zygote needs: the main thread's stack, the
//                                fds it may see, seccomp filters of its own
//                                (DIR: a writable guest directory); same output
//   mos-bindertest egl           eglInitialize with the guest's own EGL (the
//                                emulator's, through the goldfish pipe: tests/m2b.sh
//                                reads what reached the VM's pipe server), the
//                                number of configs the renderer offers, and with a
//                                renderer a pbuffer cleared and read back (GLES 2)
//   mos-bindertest asdev         the goldfish address space device, as Android 12's
//                                gralloc uses it (block, host pings, a mapping
//                                another process shares, freeing); same output
//   mos-bindertest dma           with a renderer: a buffer drawn with the CPU reaches
//                                it by its address, as the gralloc's unlock sends it
//                                (rcUpdateColorBufferDMA), and reads back; same output
//   mos-bindertest bpf           the VM's bpf maps and programs (docs/M4.md, step 2b),
//                                as bpfloader, netd and system_server use them; same
//                                output
//   mos-bindertest abstract NAME  abstract unix socket names as the VM's own
//                                (docs/M5.md): NAME binds while another VM holds
//                                it; names given back, a datagram reply, an
//                                autobound name; same output
//   mos-bindertest abstract-hold NAME SECONDS  bind and listen on NAME, say so, wait
//   mos-bindertest net           what netd needs from the kernel (docs/M4.md, step
//                                2), as this process gets it: bpf maps, the netlink
//                                families netd opens, netfilter's socket, socket
//                                options, /sys/class/net, /proc/sys/net. Measured,
//                                not checked: [INFO] lines only
//
// The client checks: lookup through servicemanager, ping, a call with the
// caller's pid/uid as the driver reports them (also after the caller changes
// its euid), a file descriptor passed in a
// transaction, a call back into the client from inside the server's handler
// (nested transaction), a one-way call, a death notification when the server
// exits, and servicemanager forgetting the dead service.
//
// AIBinder/AParcel are NDK API (29+). Service manager and thread pool calls
// are platform-only, so they are looked up in the guest's libbinder_ndk.so.
#define _GNU_SOURCE
#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <dlfcn.h>
#include <errno.h>
#include <grp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sched.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <linux/bpf.h>
#include <linux/fib_rules.h>
#include <linux/inet_diag.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_log.h>
#include <linux/netlink.h>
#include <linux/pfkeyv2.h>
#include <linux/rtnetlink.h>
#include <linux/sock_diag.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/vfs.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#undef ECHO  // <termbits.h>
enum {
  ECHO = FIRST_CALL_TRANSACTION,  // string -> "echo:"+string, calling pid, calling uid
  WRITE_FD,                       // fd -> writes a line to it
  CALL_BACK,                      // binder -> calls it with "nested", returns its answer
  QUIT,                           // one-way: the server exits
};

static binder_exception_t (*addService)(AIBinder *, const char *);
static AIBinder *(*checkService)(const char *);
static void (*setThreadPoolMaxThreadCount)(uint32_t);
static void (*startThreadPool)(void);
static void (*joinThreadPool)(void);

static void load_platform_api(void) {
  void *h = dlopen("libbinder_ndk.so", RTLD_NOW);
  if (!h) {
    fprintf(stderr, "dlopen libbinder_ndk.so: %s\n", dlerror());
    exit(2);
  }
#define SYM(var, name)                                    \
  if (!(*(void **)&var = dlsym(h, name))) {               \
    fprintf(stderr, "dlsym %s: %s\n", name, dlerror());   \
    exit(2);                                              \
  }
  SYM(addService, "AServiceManager_addService");
  SYM(checkService, "AServiceManager_checkService");
  SYM(setThreadPoolMaxThreadCount, "ABinderProcess_setThreadPoolMaxThreadCount");
  SYM(startThreadPool, "ABinderProcess_startThreadPool");
  SYM(joinThreadPool, "ABinderProcess_joinThreadPool");
}

static bool str_alloc(void *data, int32_t len, char **buf) {
  char **out = data;
  if (len < 0) {
    *out = NULL;
    return true;
  }
  *out = malloc((size_t)len);
  *buf = *out;
  return *out != NULL;
}

static void *on_create(void *args) { return args; }
static void on_destroy(void *data) { (void)data; }

// ---- the callback the client hands to the server ---------------------------------
static binder_status_t cb_transact(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *out) {
  (void)b;
  if (code != ECHO) return STATUS_UNKNOWN_TRANSACTION;
  char *s = NULL, reply[256];
  binder_status_t st = AParcel_readString(in, &s, str_alloc);
  if (st != STATUS_OK) return st;
  snprintf(reply, sizeof reply, "cb:%s", s ? s : "(null)");
  free(s);
  return AParcel_writeString(out, reply, (int32_t)strlen(reply));
}

static AIBinder_Class *test_class, *cb_class;

// ---- server ---------------------------------------------------------------------------
static binder_status_t srv_transact(AIBinder *b, transaction_code_t code, const AParcel *in, AParcel *out) {
  (void)b;
  switch (code) {
    case ECHO: {
      char *s = NULL, reply[256];
      binder_status_t st = AParcel_readString(in, &s, str_alloc);
      if (st != STATUS_OK) return st;
      snprintf(reply, sizeof reply, "echo:%s", s ? s : "(null)");
      free(s);
      AParcel_writeString(out, reply, (int32_t)strlen(reply));
      AParcel_writeInt32(out, AIBinder_getCallingPid());
      return AParcel_writeInt32(out, (int32_t)AIBinder_getCallingUid());
    }
    case WRITE_FD: {
      int fd = -1;
      binder_status_t st = AParcel_readParcelFileDescriptor(in, &fd);
      if (st != STATUS_OK) return st;
      static const char line[] = "hello through a binder fd\n";
      ssize_t n = write(fd, line, sizeof line - 1);
      close(fd);
      return AParcel_writeInt32(out, n == (ssize_t)sizeof line - 1 ? 0 : errno);
    }
    case CALL_BACK: {
      AIBinder *cb = NULL;
      binder_status_t st = AParcel_readStrongBinder(in, &cb);
      if (st != STATUS_OK || !cb) return st != STATUS_OK ? st : STATUS_UNEXPECTED_NULL;
      if (!AIBinder_associateClass(cb, cb_class)) {
        AIBinder_decStrong(cb);
        return STATUS_BAD_TYPE;
      }
      AParcel *req = NULL, *rep = NULL;
      char *s = NULL;
      st = AIBinder_prepareTransaction(cb, &req);
      if (st == STATUS_OK) st = AParcel_writeString(req, "nested", 6);
      if (st == STATUS_OK) st = AIBinder_transact(cb, ECHO, &req, &rep, 0);
      if (st == STATUS_OK) st = AParcel_readString(rep, &s, str_alloc);
      if (rep) AParcel_delete(rep);
      AIBinder_decStrong(cb);
      if (st != STATUS_OK) return st;
      st = AParcel_writeString(out, s ? s : "", s ? (int32_t)strlen(s) : 0);
      free(s);
      return st;
    }
    case QUIT:
      _exit(0);
  }
  return STATUS_UNKNOWN_TRANSACTION;
}

static int serve(const char *name) {
  AIBinder *b = AIBinder_new(test_class, NULL);
  binder_exception_t ex = addService(b, name);
  if (ex != EX_NONE) {
    fprintf(stderr, "mos-bindertest: addService(%s) failed: exception %d\n", name, (int)ex);
    return 1;
  }
  setThreadPoolMaxThreadCount(2);
  startThreadPool();
  joinThreadPool();
  return 0;
}

// ---- client ---------------------------------------------------------------------------
static int fails;
static void result(int ok, const char *what, const char *detail) {
  printf("  [%s] %s%s%s\n", ok ? "PASS" : "FAIL", what, detail && *detail ? ": " : "", detail ? detail : "");
  fflush(stdout);
  if (!ok) fails++;
}

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
static int died;
static void on_died(void *cookie) {
  (void)cookie;
  pthread_mutex_lock(&mu);
  died = 1;
  pthread_cond_broadcast(&cv);
  pthread_mutex_unlock(&mu);
}

static double now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

// ECHO "hello": the reply string, and the caller's pid and uid as the server saw them.
static binder_status_t echo(AIBinder *srv, char **s, int32_t *pid, int32_t *uid) {
  AParcel *in = NULL, *out = NULL;
  *s = NULL;
  *pid = *uid = -1;
  binder_status_t st = AIBinder_prepareTransaction(srv, &in);
  if (st == STATUS_OK) st = AParcel_writeString(in, "hello", 5);
  if (st == STATUS_OK) st = AIBinder_transact(srv, ECHO, &in, &out, 0);
  if (st == STATUS_OK) st = AParcel_readString(out, s, str_alloc);
  if (st == STATUS_OK) st = AParcel_readInt32(out, pid);
  if (st == STATUS_OK) st = AParcel_readInt32(out, uid);
  if (out) AParcel_delete(out);
  return st;
}

static int client(const char *name) {
  char d[512];
  startThreadPool();  // death notifications arrive on a binder thread

  AIBinder *srv = NULL;
  for (double end = now() + 10; !srv && now() < end; usleep(50 * 1000)) srv = checkService(name);
  result(srv != NULL, "servicemanager finds the service", name);
  if (!srv) return 1;
  result(AIBinder_associateClass(srv, test_class), "interface descriptor matches (a call)", NULL);
  binder_status_t st = AIBinder_ping(srv);
  snprintf(d, sizeof d, "status %d", st);
  result(st == STATUS_OK, "ping", d);
  {
    const int n = 2000;
    double t0 = now();
    for (int i = 0; i < n; i++) AIBinder_ping(srv);
    printf("  [INFO] ping round trip: %.1f us (%d calls)\n", (now() - t0) * 1e6 / n, n);
  }

  // a call, and who the server thinks called
  AParcel *in = NULL, *out = NULL;
  char *s = NULL;
  int32_t pid, uid;
  st = echo(srv, &s, &pid, &uid);
  snprintf(d, sizeof d, "status %d, reply \"%s\"", st, s ? s : "");
  result(st == STATUS_OK && s && !strcmp(s, "echo:hello"), "call with a string, reply", d);
  free(s);
  snprintf(d, sizeof d, "pid %d (ours %d), uid %d", pid, getpid(), uid);
  result(pid == getpid() && uid == 0, "caller's pid and uid as the server sees them", d);
  // ...as our guest euid, which we may change: the server sees the new one
  int rc = setresuid(-1, 1000, -1);
  st = echo(srv, &s, &pid, &uid);
  free(s);
  int back = setresuid(-1, 0, -1);  // our saved uid is still 0
  snprintf(d, sizeof d, "setresuid %d, status %d, uid %d, back to euid %d: %d", rc, st, uid, geteuid(), back);
  result(rc == 0 && st == STATUS_OK && uid == 1000 && back == 0 && geteuid() == 0,
         "after the caller sets its euid to 1000, the server sees uid 1000", d);

  // a file descriptor in a transaction
  int p[2];
  if (pipe(p)) return 1;
  int32_t err = -1;
  in = out = NULL;
  st = AIBinder_prepareTransaction(srv, &in);
  if (st == STATUS_OK) st = AParcel_writeParcelFileDescriptor(in, p[1]);
  close(p[1]);
  if (st == STATUS_OK) st = AIBinder_transact(srv, WRITE_FD, &in, &out, 0);
  if (st == STATUS_OK) st = AParcel_readInt32(out, &err);
  if (out) AParcel_delete(out);
  char buf[128] = {0};
  ssize_t n = st == STATUS_OK ? read(p[0], buf, sizeof buf - 1) : -1;
  close(p[0]);
  if (n > 0 && buf[n - 1] == '\n') buf[n - 1] = 0;
  snprintf(d, sizeof d, "status %d, server errno %d, read \"%s\"", st, err, buf);
  result(st == STATUS_OK && err == 0 && !strcmp(buf, "hello through a binder fd"), "file descriptor passed to the server", d);

  // the server calls back into us while we wait for its reply
  AIBinder *cb = AIBinder_new(cb_class, NULL);
  in = out = NULL;
  s = NULL;
  st = AIBinder_prepareTransaction(srv, &in);
  if (st == STATUS_OK) st = AParcel_writeStrongBinder(in, cb);
  if (st == STATUS_OK) st = AIBinder_transact(srv, CALL_BACK, &in, &out, 0);
  if (st == STATUS_OK) st = AParcel_readString(out, &s, str_alloc);
  if (out) AParcel_delete(out);
  snprintf(d, sizeof d, "status %d, reply \"%s\"", st, s ? s : "");
  result(st == STATUS_OK && s && !strcmp(s, "cb:nested"), "nested call back into the client", d);
  free(s);
  AIBinder_decStrong(cb);

  // death notification: a one-way call makes the server exit
  AIBinder_DeathRecipient *dr = AIBinder_DeathRecipient_new(on_died);
  st = AIBinder_linkToDeath(srv, dr, NULL);
  snprintf(d, sizeof d, "status %d", st);
  result(st == STATUS_OK, "linkToDeath", d);
  in = out = NULL;
  st = AIBinder_prepareTransaction(srv, &in);
  if (st == STATUS_OK) st = AIBinder_transact(srv, QUIT, &in, &out, FLAG_ONEWAY);
  snprintf(d, sizeof d, "status %d", st);
  result(st == STATUS_OK, "one-way call", d);
  struct timespec until;
  clock_gettime(CLOCK_REALTIME, &until);
  until.tv_sec += 10;
  pthread_mutex_lock(&mu);
  while (!died && pthread_cond_timedwait(&cv, &mu, &until) == 0) {
  }
  int got = died;
  pthread_mutex_unlock(&mu);
  result(got, "death notification when the server exits", NULL);
  st = AIBinder_ping(srv);
  snprintf(d, sizeof d, "status %d", st);
  result(st == STATUS_DEAD_OBJECT, "calls to the dead server fail with DEAD_OBJECT", d);
  AIBinder_decStrong(srv);

  AIBinder *gone = srv;
  for (double end = now() + 5; gone && now() < end; usleep(50 * 1000)) {
    gone = checkService(name);
    if (gone) AIBinder_decStrong(gone);
  }
  result(gone == NULL, "servicemanager drops the dead service", NULL);
  return fails ? 1 : 0;
}

// ---- the guest's credentials ------------------------------------------------------
// The guest starts as root whatever the host uid is, and set*id follow the
// kernel's rules on the guest's ids. Ends unprivileged: run it last.
static int creds(void) {
  char d[256];
  uid_t r = 9, e = 9, sv = 9;
  getresuid(&r, &e, &sv);
  snprintf(d, sizeof d, "uid %d euid %d gid %d egid %d, resuid %d %d %d", getuid(), geteuid(), getgid(), getegid(), r, e, sv);
  result(getuid() == 0 && geteuid() == 0 && getgid() == 0 && getegid() == 0 && r == 0 && e == 0 && sv == 0,
         "a guest process starts as root", d);
  snprintf(d, sizeof d, "AT_UID %lu AT_EUID %lu AT_GID %lu AT_EGID %lu", getauxval(AT_UID), getauxval(AT_EUID),
           getauxval(AT_GID), getauxval(AT_EGID));
  result(!getauxval(AT_UID) && !getauxval(AT_EUID) && !getauxval(AT_GID) && !getauxval(AT_EGID),
         "the aux vector agrees", d);

  gid_t set[2] = {1004, 1007}, got[4] = {0};
  int rc = setgroups(2, set);
  int n = getgroups(4, got), n0 = getgroups(0, NULL);
  errno = 0;
  int small = getgroups(1, got);
  int small_err = errno;
  snprintf(d, sizeof d, "setgroups %d, getgroups %d [%d %d], count %d, too small %d/%s", rc, n, got[0], got[1], n0,
           small, strerror(small_err));
  result(rc == 0 && n == 2 && got[0] == 1004 && got[1] == 1007 && n0 == 2 && small == -1 && small_err == EINVAL,
         "setgroups and getgroups", d);

  int g = setresgid(1000, 1000, 1000);
  int u = setresuid(1000, 1000, 0);
  getresuid(&r, &e, &sv);
  snprintf(d, sizeof d, "setresgid %d, setresuid %d: gid %d, resuid %d %d %d", g, u, getgid(), r, e, sv);
  result(g == 0 && u == 0 && getgid() == 1000 && r == 1000 && e == 1000 && sv == 0,
         "root may set any ids (setresgid, setresuid)", d);

  errno = 0;
  int u2 = setuid(2000);
  int u2_err = errno;
  errno = 0;
  int gs = setgroups(0, NULL);
  int gs_err = errno;
  snprintf(d, sizeof d, "setuid(2000) %d/%s, setgroups %d/%s", u2, strerror(u2_err), gs, strerror(gs_err));
  result(u2 == -1 && u2_err == EPERM && gs == -1 && gs_err == EPERM, "an unprivileged process may not", d);

  int up = setresuid(-1, 0, -1);
  int down = setuid(1000);  // privileged again: sets real, effective and saved
  getresuid(&r, &e, &sv);
  errno = 0;
  int again = setresuid(-1, 0, -1);
  int again_err = errno;
  snprintf(d, sizeof d, "back to euid 0: %d, setuid(1000) %d: resuid %d %d %d, euid 0 again: %d/%s", up, down, r, e,
           sv, again, strerror(again_err));
  result(up == 0 && down == 0 && r == 1000 && e == 1000 && sv == 1000 && again == -1 && again_err == EPERM,
         "the saved uid: regain root from it, or drop it for good", d);
  return fails ? 1 : 0;
}

// ---- what init needs from the kernel ----------------------------------------------
#define ALL_CAPS ((1ULL << 41) - 1)  // CAP_CHOWN .. CAP_CHECKPOINT_RESTORE
static uint64_t caps(int which) {    // 0 effective, 1 permitted, 2 inheritable
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2];
  memset(d, 0, sizeof d);
  if (syscall(__NR_capget, &h, d)) return ~0ULL;
  uint32_t lo = which == 0 ? d[0].effective : which == 1 ? d[0].permitted : d[0].inheritable;
  uint32_t hi = which == 0 ? d[1].effective : which == 1 ? d[1].permitted : d[1].inheritable;
  return lo | (uint64_t)hi << 32;
}
static int set_caps(uint64_t eff, uint64_t prm, uint64_t inh) {
  struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
  struct __user_cap_data_struct d[2] = {{(uint32_t)eff, (uint32_t)prm, (uint32_t)inh},
                                        {(uint32_t)(eff >> 32), (uint32_t)(prm >> 32), (uint32_t)(inh >> 32)}};
  return (int)syscall(__NR_capset, &h, d);
}
// Run fn in a child (it may drop privileges for good); its failures count.
static void in_child(void (*fn)(void *), void *arg) {
  fflush(stdout);
  pid_t pid = fork();
  if (pid == 0) {
    fn(arg);
    fflush(stdout);
    _exit(fails);
  }
  int st = 0;
  waitpid(pid, &st, 0);
  fails += WIFEXITED(st) ? WEXITSTATUS(st) : 1;
}
static void owner_of(const char *path, char *out, size_t cap) {
  struct stat st;
  if (stat(path, &st)) snprintf(out, cap, "stat: %s", strerror(errno));
  else snprintf(out, cap, "%d:%d", (int)st.st_uid, (int)st.st_gid);
}

static const char *self_exe, *kdir;

// The way init starts a service with capabilities (Service::Start): keep
// them across setuid, then set exactly those, ambient so they survive exec.
static void service_caps(void *arg) {
  (void)arg;
  char d[256];
  unsigned long sb = (unsigned long)prctl(PR_GET_SECUREBITS);
  int s1 = prctl(PR_SET_SECUREBITS, sb | (1 << 4) | (1 << 5));  // KEEP_CAPS, locked
  int g = setresgid(1000, 1000, 1000), u = setresuid(1000, 1000, 1000);
  uint64_t eff = caps(0), prm = caps(1);
  uint64_t keep = 1ULL << CAP_NET_BIND_SERVICE;
  int cs = set_caps(keep | 1ULL << CAP_SETPCAP, keep | 1ULL << CAP_SETPCAP, keep);
  int drop = prctl(PR_CAPBSET_DROP, CAP_SYS_ADMIN, 0, 0, 0);
  int cs2 = set_caps(keep, keep, keep);
  errno = 0;
  int drop2 = prctl(PR_CAPBSET_DROP, CAP_SYS_BOOT, 0, 0, 0);
  int drop2_err = errno;
  int amb = prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_NET_BIND_SERVICE, 0, 0);
  snprintf(d, sizeof d,
           "securebits %d, setresgid %d setresuid %d: eff %#llx prm %#llx; capset %d, bounding drop %d, "
           "capset %d, drop without SETPCAP %d/%s, ambient raise %d",
           s1, g, u, (unsigned long long)eff, (unsigned long long)prm, cs, drop, cs2, drop2, strerror(drop2_err), amb);
  result(s1 == 0 && g == 0 && u == 0 && eff == 0 && prm == ALL_CAPS && cs == 0 && drop == 0 && cs2 == 0 &&
             drop2 == -1 && drop2_err == EPERM && amb == 0 && prctl(PR_CAPBSET_READ, CAP_SYS_ADMIN) == 0,
         "a service's capabilities, as init sets them (keep-caps, capset, bounding set, ambient)", d);
  fflush(stdout);
  execl(self_exe, self_exe, "kernel-after-exec", (char *)NULL);
  result(0, "exec", strerror(errno));
}

static int after_exec(void) {
  char d[128];
  uint64_t keep = 1ULL << CAP_NET_BIND_SERVICE;
  snprintf(d, sizeof d, "uid %d, eff %#llx prm %#llx inh %#llx", getuid(), (unsigned long long)caps(0),
           (unsigned long long)caps(1), (unsigned long long)caps(2));
  result(getuid() == 1000 && caps(0) == keep && caps(1) == keep && caps(2) == keep,
         "after exec, a non-root service has its ambient capabilities", d);
  return fails ? 1 : 0;
}

static void plain_setuid(void *arg) {
  (void)arg;
  char d[128];
  int u = setuid(1000);
  snprintf(d, sizeof d, "setuid %d: eff %#llx prm %#llx", u, (unsigned long long)caps(0), (unsigned long long)caps(1));
  result(u == 0 && caps(0) == 0 && caps(1) == 0, "root becoming a user loses its capabilities", d);
}

// A non-root process creates files as itself and may not give them away.
static void user_files(void *arg) {
  char *path = arg, d[256], own[64], own2[64];
  gid_t gs[1] = {1004};
  setgroups(1, gs);
  setresgid(1000, 1000, 1000);
  setresuid(1000, 1000, 1000);
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
  owner_of(path, own, sizeof own);
  errno = 0;
  int c1 = chown(path, 2000, -1);
  int c1_err = errno;
  int c2 = chown(path, -1, 1004);
  owner_of(path, own2, sizeof own2);
  snprintf(d, sizeof d, "open %d, owner %s; chown to 2000 %d/%s; chgrp to 1004 (a group of ours) %d: %s", fd >= 0, own,
           c1, strerror(c1_err), c2, own2);
  result(fd >= 0 && !strcmp(own, "1000:1000") && c1 == -1 && c1_err == EPERM && c2 == 0 && !strcmp(own2, "1000:1004"),
         "a user's files are its own, and it may not give them away", d);
  if (fd >= 0) close(fd);
}

// A process that changed its ids, as its peer sees it: connects, says so on
// the pipe, and waits for the server to hang up.
static void peer_client(struct sockaddr_un *a, int ready) {
  setresgid(1000, 1000, 1000);
  setresuid(1000, 1000, 1000);
  int s = socket(AF_UNIX, SOCK_STREAM, 0);
  if (connect(s, (struct sockaddr *)a, sizeof *a)) _exit(1);
  write(ready, "c", 1);
  char c;
  read(s, &c, 1);
  _exit(0);
}

// ---- what zygote needs ------------------------------------------------------------
// The main thread's stack as bionic finds it (/proc/self/stat's startstack,
// /proc/self/maps, RLIMIT_STACK) and ART uses it: it protects the lowest page.
static void main_stack(void) {
  char d[256];
  pthread_attr_t at;
  void *base = NULL;
  size_t size = 0;
  int g = pthread_getattr_np(pthread_self(), &at);
  if (!g) pthread_attr_getstack(&at, &base, &size), pthread_attr_destroy(&at);
  char here;
  uintptr_t h = (uintptr_t)&here, b = (uintptr_t)base;
  long page = sysconf(_SC_PAGESIZE);
  int prot = base ? mprotect(base, (size_t)page, PROT_NONE) : -1;
  int prot_err = errno;
  if (!prot) mprotect(base, (size_t)page, PROT_READ | PROT_WRITE);
  snprintf(d, sizeof d, "pthread_getattr_np %d: %#lx + %zu KiB, here %#lx; protect the lowest page %d/%s", g,
           (unsigned long)b, size >> 10, (unsigned long)h, prot, prot ? strerror(prot_err) : "ok");
  result(!g && h > b && h < b + size && prot == 0, "the main thread's stack, as ART finds and guards it", d);
}

// zygote looks at every fd in /proc/self/fd before it forks, and refuses
// what it can't reopen in the child (a directory, for one): the runtime's own
// fds must not be there.
static void own_fds(void) {
  char d[256] = "";
  DIR *dir = opendir("/proc/self/fd");
  int n = 0, bad = 0;
  struct dirent *e;
  while (dir && (e = readdir(dir))) {
    if (e->d_name[0] == '.') continue;
    int fd = atoi(e->d_name);
    struct stat st;
    n++;
    if (fd != dirfd(dir) && !fstat(fd, &st) && S_ISDIR(st.st_mode)) {
      bad++;
      snprintf(d + strlen(d), sizeof d - strlen(d), "%d is a directory; ", fd);
    }
  }
  if (dir) closedir(dir);
  snprintf(d + strlen(d), sizeof d - strlen(d), "%d fds listed", n);
  result(dir && n >= 3 && !bad, "/proc/self/fd lists the guest's fds only", d);
}

// A filter of the guest's own (as minijail and zygote install): it decides
// for the guest's calls (a trap reaches the guest's handler, an error comes
// back), and the runtime's calls for the guest still work.
static volatile int sys_trapped, sys_nr[2], sys_errno[2];
static void on_sys(int sig, siginfo_t *si, void *uc) {
  (void)sig, (void)uc;
  if (sys_trapped < 2) {
    sys_nr[sys_trapped] = si->si_syscall;
    sys_errno[sys_trapped] = si->si_errno;
  }
  sys_trapped++;
}
static void guest_seccomp(void *arg) {
  (void)arg;
  char d[256];
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_sys;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSYS, &sa, NULL);
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getppid, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
    // Chromium's sandbox numbers its traps (the data), and its handler needs the number.
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getpgid, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 7),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_memfd_create, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {(unsigned short)(sizeof f / sizeof *f), f};
  int nnp = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  int in = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
  long pp = syscall(__NR_getppid);
  syscall(__NR_getpgid, 0);
  errno = 0;
  long mf = syscall(__NR_memfd_create, "x", 0);
  int mf_err = errno;
  // The runtime serves /proc/self/stat from a memfd of its own.
  FILE *st = fopen("/proc/self/stat", "r");
  char line[64] = "";
  if (st) fgets(line, sizeof line, st), fclose(st);
  snprintf(d, sizeof d, "install %d/%d; trapped %d: getppid (nr %d, data %d) -> %ld, getpgid (nr %d, data %d); "
           "memfd_create %ld/%s; /proc/self/stat (the runtime's memfd) %s", nnp, in, sys_trapped, sys_nr[0],
           sys_errno[0], pp, sys_nr[1], sys_errno[1], mf, strerror(mf_err), st ? "read" : strerror(errno));
  result(nnp == 0 && in == 0 && sys_trapped == 2 && sys_nr[0] == __NR_getppid && sys_errno[0] == 0 &&
             sys_nr[1] == __NR_getpgid && sys_errno[1] == 7 && mf == -1 && mf_err == EACCES && st && line[0],
         "a seccomp filter of the guest's own: it decides for the guest, not for the runtime", d);
}

// Chromium 91's sandbox (the image's WebView) allows F_ADD_SEALS with the
// seal, grow and shrink seals only, and crashes the renderer on any other
// (trap 1, its CrashSIGSYS). The VM's ashmem is a memfd, which libcutils
// makes read-only with F_SEAL_FUTURE_WRITE in place of the ashmem ioctl a
// device makes: the runtime carries that seal out (Chromium allows it from
// 101). Other seals are still the guest's filter's to refuse.
static void chromium_seal(void *arg) {
  (void)arg;
  char d[256];
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_sigaction = on_sys;
  sa.sa_flags = SA_SIGINFO;
  sigaction(SIGSYS, &sa, NULL);
  int fd = (int)syscall(__NR_memfd_create, "mos-ashmem", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  struct sock_filter f[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_fcntl, 0, 5),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, F_ADD_SEALS, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
    BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, ~(uint32_t)(F_SEAL_SEAL | F_SEAL_GROW | F_SEAL_SHRINK), 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
  };
  struct sock_fprog prog = {(unsigned short)(sizeof f / sizeof *f), f};
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
  int in = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
  sys_trapped = 0;
  int ro = fcntl(fd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE);
  int after_ro = sys_trapped;
  int seals = fcntl(fd, F_GET_SEALS);
  fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE);  // not ashmem's: the guest's filter traps it
  snprintf(d, sizeof d, "memfd %s; filter %d; F_SEAL_FUTURE_WRITE %d (trapped %d), seals 0x%x; "
           "F_SEAL_WRITE trapped %d (nr %d, data %d)", fd >= 0 ? "ok" : strerror(errno), in, ro, after_ro,
           seals, sys_trapped - after_ro, sys_nr[0], sys_errno[0]);
  result(fd >= 0 && in == 0 && ro == 0 && after_ro == 0 && seals >= 0 && (seals & F_SEAL_FUTURE_WRITE) &&
             sys_trapped == 1 && sys_nr[0] == __NR_fcntl && sys_errno[0] == 1,
         "ashmem's read-only seal under Chromium 91's sandbox, which refuses it (the image's WebView)", d);
}

static void *rt_thread(void *arg) { return arg; }

// Android 12's linker maps libraries with PROT_BTI where the CPU has branch
// protection, which Chromium 91's sandbox (the image's WebView) refuses: the
// VM's processes see a CPU without it, and without memory tagging.
static void cpu_features(void) {
#if defined(__aarch64__)
  char d[96];
  unsigned long h2 = getauxval(AT_HWCAP2);
  snprintf(d, sizeof d, "AT_HWCAP2 %#lx: BTI %d, MTE %d", h2, !!(h2 & (1UL << 17)), !!(h2 & (1UL << 18)));
  result(!(h2 & ((1UL << 17) | (1UL << 18) | (1UL << 22))),
         "the guest's CPU has no branch protection or memory tagging, as Android 12's WebView expects", d);
#endif
}

// AlarmManager's timers (system_server): a timerfd on each alarm clock, which
// takes CAP_WAKE_ALARM; without them it falls back to a path that crashes
// system_server on the first alarm with a listener.
static void alarm_timers(void) {
  char d[256];
  int fd = timerfd_create(CLOCK_BOOTTIME_ALARM, TFD_NONBLOCK | TFD_CLOEXEC);
  int fe = fd < 0 ? errno : 0;
  int fr = timerfd_create(CLOCK_REALTIME_ALARM, TFD_NONBLOCK | TFD_CLOEXEC);
  struct itimerspec its = {.it_value = {.tv_nsec = 10 * 1000 * 1000}};
  int set = fd >= 0 ? timerfd_settime(fd, 0, &its, NULL) : -1;
  uint64_t n = 0;
  struct pollfd pf = {.fd = fd, .events = POLLIN};
  int pr = fd >= 0 ? poll(&pf, 1, 1000) : -1;
  ssize_t rd = pr == 1 ? read(fd, &n, sizeof n) : -1;
  snprintf(d, sizeof d, "boot time alarm %s, real time alarm %s; armed for 10 ms %d, fired %d, expirations %llu",
           fd >= 0 ? "ok" : strerror(fe), fr >= 0 ? "ok" : strerror(errno), set, pr, (unsigned long long)n);
  result(fd >= 0 && fr >= 0 && set == 0 && pr == 1 && rd == sizeof n && n == 1,
         "alarm timers, as AlarmManager arms them (timerfd on the alarm clocks, with CAP_WAKE_ALARM)", d);
  if (fd >= 0) close(fd);
  if (fr >= 0) close(fr);

  // Bluetooth's alarms: a POSIX timer on the boot time alarm clock (it aborts
  // without one).
  struct sigevent sev = {.sigev_notify = SIGEV_NONE};
  timer_t tm;
  int tc = timer_create(CLOCK_BOOTTIME_ALARM, &sev, &tm);
  int te = tc ? errno : 0;
  int ts = tc ? -1 : timer_settime(tm, 0, &its, NULL);
  struct itimerspec left = {.it_value = {.tv_sec = 1}};
  if (ts == 0) {
    struct timespec nap = {.tv_nsec = 30 * 1000 * 1000};
    nanosleep(&nap, NULL);
    timer_gettime(tm, &left);
  }
  snprintf(d, sizeof d, "timer_create %s; armed for 10 ms %d, left after 30 ms %ld ns", tc ? strerror(te) : "ok", ts,
           (long)(left.it_value.tv_sec * 1000000000L + left.it_value.tv_nsec));
  result(tc == 0 && ts == 0 && left.it_value.tv_sec == 0 && left.it_value.tv_nsec == 0,
         "a POSIX timer on an alarm clock, as Bluetooth arms its alarms (timer_create)", d);
  if (tc == 0) timer_delete(tm);

  // ...whose callback thread is a real-time one (bionic's pthread_create
  // fails when the policy is refused).
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setinheritsched(&at, PTHREAD_EXPLICIT_SCHED);
  pthread_attr_setschedpolicy(&at, SCHED_FIFO);
  struct sched_param sp = {.sched_priority = 1};
  pthread_attr_setschedparam(&at, &sp);
  pthread_t th;
  int pc = pthread_create(&th, &at, rt_thread, NULL);
  if (pc == 0) pthread_join(th, NULL);
  pthread_attr_destroy(&at);
  snprintf(d, sizeof d, "pthread_create with SCHED_FIFO: %s", pc ? strerror(pc) : "ok");
  result(pc == 0, "a real-time thread, as Bluetooth makes its timer thread (CAP_SYS_NICE)", d);
}

// Shared memory as libcutils makes ashmem from a memfd (the VM sets
// sys.use_memfd): made read-only (ASharedMemory_setProt) by sealing it
// F_SEAL_FUTURE_WRITE. ashmem then refuses writable mappings, private ones
// too, and WebView's Chromium tells a read-only region by that
// (ashmem_get_prot_region tries one).
static void shared_memory(void) {
  char d[256];
  long ps = sysconf(_SC_PAGESIZE);
  int fd = (int)syscall(__NR_memfd_create, "mos-ashmem", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  int tr = fd >= 0 ? ftruncate(fd, ps) : -1;
  void *rw = fd >= 0 ? mmap(NULL, (size_t)ps, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0) : MAP_FAILED;
  int before = rw != MAP_FAILED;
  if (before) munmap(rw, (size_t)ps);
  int seal = fd >= 0 ? fcntl(fd, F_ADD_SEALS, F_SEAL_FUTURE_WRITE | F_SEAL_SEAL) : -1;
  errno = 0;
  void *probe = fd >= 0 ? mmap(NULL, (size_t)ps, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0) : MAP_FAILED;
  int probe_err = errno;
  if (probe != MAP_FAILED) munmap(probe, (size_t)ps);
  void *ro = fd >= 0 ? mmap(NULL, (size_t)ps, PROT_READ, MAP_SHARED, fd, 0) : MAP_FAILED;
  if (ro != MAP_FAILED) munmap(ro, (size_t)ps);
  snprintf(d, sizeof d, "memfd %s, size %d; writable private map before %d; seal %d; then writable private map %s, read-only map %d",
           fd >= 0 ? "ok" : strerror(errno), tr, before, seal,
           probe == MAP_FAILED ? strerror(probe_err) : "ok", ro != MAP_FAILED);
  result(fd >= 0 && tr == 0 && before && seal == 0 && probe == MAP_FAILED && probe_err == EPERM && ro != MAP_FAILED,
         "read-only shared memory, as libcutils seals it, refuses writable mappings as ashmem does", d);
  if (fd >= 0) close(fd);
}

static int kernel(void) {
  char d[512], p1[256], p2[256], own[64], own2[64];
  uint64_t eff = caps(0), prm = caps(1), inh = caps(2);
  errno = 0;
  int last = prctl(PR_CAPBSET_READ, 40, 0, 0, 0), beyond = prctl(PR_CAPBSET_READ, 41, 0, 0, 0);
  int beyond_err = errno;
  snprintf(d, sizeof d, "eff %#llx prm %#llx inh %#llx, bounding set: cap 40 %d, cap 41 %d/%s", (unsigned long long)eff,
           (unsigned long long)prm, (unsigned long long)inh, last, beyond, strerror(beyond_err));
  result(eff == ALL_CAPS && prm == ALL_CAPS && inh == 0 && last == 1 && beyond == -1 && beyond_err == EINVAL,
         "root starts with every capability", d);
  in_child(service_caps, NULL);
  in_child(plain_setuid, NULL);

  // Owners
  snprintf(p1, sizeof p1, "%s/mos-owned", kdir);
  unlink(p1);
  int fd = open(p1, O_WRONLY | O_CREAT | O_EXCL, 0600);
  owner_of(p1, own, sizeof own);
  int c = chown(p1, 1000, 1001);
  owner_of(p1, own2, sizeof own2);
  struct stat fst;
  fstat(fd, &fst);
  snprintf(d, sizeof d, "created: %s; chown 1000:1001 %d: stat %s, fstat %d:%d", own, c, own2, (int)fst.st_uid,
           (int)fst.st_gid);
  result(fd >= 0 && !strcmp(own, "0:0") && c == 0 && !strcmp(own2, "1000:1001") && fst.st_uid == 1000 &&
             fst.st_gid == 1001,
         "root's files are root's, and chown changes the owner the guest sees", d);
  close(fd);
  unlink(p1);
  snprintf(p2, sizeof p2, "%s/mos-user-file", kdir);
  unlink(p2);
  in_child(user_files, p2);
  unlink(p2);

  // The signal mask
  sigset_t set, cur, pend;
  sigemptyset(&set);
  sigaddset(&set, SIGUSR1);
  sigaddset(&set, SIGSYS);
  sigprocmask(SIG_BLOCK, &set, NULL);
  sigprocmask(SIG_BLOCK, NULL, &cur);
  signal(SIGUSR1, SIG_DFL);  // would kill us if delivered
  raise(SIGUSR1);
  sigpending(&pend);
  snprintf(d, sizeof d, "SIGUSR1 blocked %d, pending %d; SIGSYS blocked %d", sigismember(&cur, SIGUSR1),
           sigismember(&pend, SIGUSR1), sigismember(&cur, SIGSYS));
  result(sigismember(&cur, SIGUSR1) == 1 && sigismember(&pend, SIGUSR1) == 1 && sigismember(&cur, SIGSYS) == 0,
         "sigprocmask blocks signals (but never SIGSYS)", d);
  signal(SIGUSR1, SIG_IGN);
  sigprocmask(SIG_UNBLOCK, &set, NULL);

  // Unix socket names and peers
  struct sockaddr_un a = {.sun_family = AF_UNIX}, got = {0};
  snprintf(a.sun_path, sizeof a.sun_path, "%s/mos-sock", kdir);
  unlink(a.sun_path);
  int ls = socket(AF_UNIX, SOCK_STREAM, 0);
  int b = bind(ls, (struct sockaddr *)&a, sizeof a);
  listen(ls, 1);
  socklen_t gl = sizeof got;
  getsockname(ls, (struct sockaddr *)&got, &gl);
  int pipefd[2];
  pipe(pipefd);
  fflush(stdout);
  pid_t peer = fork();
  if (peer == 0) peer_client(&a, pipefd[1]);
  char ready = 0;
  read(pipefd[0], &ready, 1);
  int cs = accept(ls, NULL, NULL);
  struct ucred cr = {0};
  socklen_t cl = sizeof cr;
  int pc = getsockopt(cs, SOL_SOCKET, SO_PEERCRED, &cr, &cl);
  char con[64] = "";
  socklen_t conl = sizeof con;
  int ps = getsockopt(cs, SOL_SOCKET, SO_PEERSEC, con, &conl);
  snprintf(d, sizeof d, "bind %d, getsockname \"%s\"; peer: SO_PEERCRED %d uid %d gid %d, SO_PEERSEC %d \"%s\"", b,
           got.sun_path, pc, (int)cr.uid, (int)cr.gid, ps, con);
  result(b == 0 && !strcmp(got.sun_path, a.sun_path) && pc == 0 && cr.uid == 1000 && cr.gid == 1000 && ps == 0 &&
             !strcmp(con, "u:r:kernel:s0"),
         "unix sockets: the guest's path, the peer's guest uid and context", d);
  close(cs);
  close(ls);
  waitpid(peer, NULL, 0);
  unlink(a.sun_path);

  // Mounts, namespaces, tunables, labels
  int m = mount("tmpfs", kdir, "tmpfs", MS_NOSUID, "mode=0755"), un = unshare(CLONE_NEWNS);
  errno = 0;
  int m2 = mount("tmpfs", "/no/such/dir", "tmpfs", 0, NULL);
  int m2_err = errno;
  snprintf(d, sizeof d, "mount %d, unshare(CLONE_NEWNS) %d, mount on a missing dir %d/%s", m, un, m2, strerror(m2_err));
  result(m == 0 && un == 0 && m2 == -1 && m2_err == ENOENT, "mounts and mount namespaces succeed (one tree)", d);
  char v[16] = "";
  FILE *f = fopen("/proc/sys/kernel/kptr_restrict", "r");
  FILE *w = fopen("/proc/sys/kernel/kptr_restrict", "w");
  if (w) fputs("2\n", w), fclose(w);
  if (f) fscanf(f, "%15s", v), fclose(f);
  snprintf(d, sizeof d, "kptr_restrict: open %d/%d, reads back \"%s\"", f != NULL, w != NULL, v);
  result(f && w && !strcmp(v, "2"), "kernel tunables are the VM's (write, read back)", d);
  char label[128] = "";
  ssize_t ll = getxattr("/system/bin/sh", "security.selinux", label, sizeof label - 1);
  int sl = setxattr("/system/bin/sh", "security.selinux", "u:object_r:shell_exec:s0", 25, 0);
  snprintf(d, sizeof d, "getxattr %zd \"%s\", setxattr %d", ll, label, sl);
  result(ll > 0 && !strncmp(label, "u:object_r:", 11) && sl == 0, "files have SELinux labels", d);

  // What zygote needs
  main_stack();
  own_fds();
  in_child(guest_seccomp, NULL);
  in_child(chromium_seal, NULL);
  alarm_timers();
  shared_memory();
  cpu_features();
  return fails ? 1 : 0;
}

// The guest's EGL: libEGL loads the driver ro.hardware.egl names, the
// emulator's (libEGL_emulation), whose eglInitialize connects to the host's
// renderer through the goldfish pipe (docs/M3.md). Prints what it returns,
// then, if it came up, draws: a GLES 2 context on a small pbuffer, cleared to
// a color and read back, all of it done by the renderer.
#define GL_SYM(lib, name) __typeof__(name) *p_##name = (__typeof__(name) *)dlsym(lib, #name)
static int egl(void) {
  void *h = dlopen("libEGL.so", RTLD_NOW);
  void *g = h ? dlopen("libGLESv2.so", RTLD_NOW) : NULL;
  if (!h || !g) {
    printf("dlopen libEGL.so, libGLESv2.so: %s\n", dlerror());
    return 1;
  }
  GL_SYM(h, eglGetDisplay);
  GL_SYM(h, eglInitialize);
  GL_SYM(h, eglGetConfigs);
  GL_SYM(h, eglGetError);
  GL_SYM(h, eglChooseConfig);
  GL_SYM(h, eglCreatePbufferSurface);
  GL_SYM(h, eglCreateContext);
  GL_SYM(h, eglMakeCurrent);
  GL_SYM(h, eglDestroyContext);
  GL_SYM(h, eglDestroySurface);
  GL_SYM(h, eglTerminate);
  GL_SYM(g, glGetString);
  GL_SYM(g, glClearColor);
  GL_SYM(g, glClear);
  GL_SYM(g, glReadPixels);
  if (!p_eglGetDisplay || !p_eglInitialize || !p_eglGetConfigs || !p_eglGetError || !p_eglChooseConfig ||
      !p_eglCreatePbufferSurface || !p_eglCreateContext || !p_eglMakeCurrent || !p_eglDestroyContext ||
      !p_eglDestroySurface || !p_eglTerminate || !p_glGetString || !p_glClearColor || !p_glClear || !p_glReadPixels) {
    printf("libEGL.so, libGLESv2.so: missing symbols\n");
    return 1;
  }
  EGLDisplay d = p_eglGetDisplay(EGL_DEFAULT_DISPLAY);
  EGLint major = 0, minor = 0, configs = 0;
  EGLBoolean ok = p_eglInitialize(d, &major, &minor);
  EGLint error = p_eglGetError();
  if (ok) p_eglGetConfigs(d, NULL, 0, &configs);
  printf("eglGetDisplay %s, eglInitialize %u (error %#x), EGL %d.%d, %d configs\n", d ? "ok" : "none", ok, error,
         major, minor, configs);
  if (!ok) return 0;

  static const EGLint want[] = {EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
                                EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8, EGL_NONE};
  static const EGLint size[] = {EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE};
  static const EGLint es2[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
  EGLConfig cfg = NULL;
  EGLint n = 0;
  if (!p_eglChooseConfig(d, want, &cfg, 1, &n) || n < 1) {
    printf("eglChooseConfig (RGBA8888, GLES 2, pbuffer): %d configs, error %#x\n", n, p_eglGetError());
    return 0;
  }
  EGLSurface surface = p_eglCreatePbufferSurface(d, cfg, size);
  EGLContext ctx = surface != EGL_NO_SURFACE ? p_eglCreateContext(d, cfg, EGL_NO_CONTEXT, es2) : EGL_NO_CONTEXT;
  EGLBoolean current = ctx != EGL_NO_CONTEXT && p_eglMakeCurrent(d, surface, surface, ctx);
  if (!current) {
    printf("pbuffer %s, context %s, eglMakeCurrent %u: error %#x\n", surface != EGL_NO_SURFACE ? "ok" : "none",
           ctx != EGL_NO_CONTEXT ? "ok" : "none", current, p_eglGetError());
    return 0;
  }
  const char *renderer = (const char *)p_glGetString(GL_RENDERER), *version = (const char *)p_glGetString(GL_VERSION);
  p_glClearColor(0.25f, 0.5f, 0.75f, 1.0f);  // 64, 128, 191, 255 (to within 1)
  p_glClear(GL_COLOR_BUFFER_BIT);
  unsigned char px[4] = {0, 0, 0, 0};
  p_glReadPixels(8, 8, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
  static const int want_px[4] = {64, 128, 191, 255};
  int same = 1;
  for (int i = 0; i < 4; i++)
    if (px[i] < want_px[i] - 1 || px[i] > want_px[i] + 1) same = 0;
  printf("GL_RENDERER \"%s\", GL_VERSION \"%s\"; cleared a pbuffer to 64,128,191,255, read back %u,%u,%u,%u (%s)\n",
         renderer ? renderer : "(null)", version ? version : "(null)", px[0], px[1], px[2], px[3],
         same ? "as cleared" : "not as cleared");
  p_eglMakeCurrent(d, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
  p_eglDestroyContext(d, ctx);
  p_eglDestroySurface(d, surface);
  p_eglTerminate(d);
  return 0;
}

// ---- the goldfish address space device ----------------------------------------------
// goldfish-opengl's goldfish_address_space_android.impl, which the gralloc
// HALs (allocator3, mapper3) use for every buffer's memory.
struct as_allocate { uint64_t size, offset, phys_addr; };
struct as_ping {
  uint64_t offset, size, metadata;
  uint32_t version, wait_fd, wait_flags, direction;
};
#define AS_ALLOCATE_BLOCK _IOWR('G', 10, struct as_allocate)
#define AS_DEALLOCATE_BLOCK _IOWR('G', 11, uint64_t)
#define AS_PING _IOWR('G', 12, struct as_ping)

static long as_ping(int fd, uint64_t offset, uint64_t size, uint64_t metadata, uint64_t *reply) {
  struct as_ping p = {.offset = offset, .size = size, .metadata = metadata, .version = sizeof p};
  long r = ioctl(fd, AS_PING, &p);
  *reply = p.metadata;
  return r < 0 ? -errno : r;
}

static int asdev(void) {
  char d[256];
  int fd = open("/dev/goldfish_address_space", O_RDWR | O_CLOEXEC);
  uint64_t reply = 1;
  long r = fd < 0 ? -errno : as_ping(fd, 0, 0, 5 /* the host memory allocator */, &reply);
  snprintf(d, sizeof d, "open %s, ping %ld, reply %llu", fd < 0 ? strerror(errno) : "ok", r,
           (unsigned long long)reply);
  result(fd >= 0 && r == 0 && reply == 0, "/dev/goldfish_address_space opens as the host memory allocator", d);
  if (fd < 0) return 1;

  // hostMalloc(): a block, the host told, the block mapped through the fd.
  struct as_allocate a = {.size = 256};
  r = ioctl(fd, AS_ALLOCATE_BLOCK, &a) < 0 ? -errno : 0;
  long pr = r ? r : as_ping(fd, a.offset, a.size, 1 /* allocate */, &reply);
  unsigned char *m = r ? MAP_FAILED : mmap(NULL, a.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)a.offset);
  snprintf(d, sizeof d, "allocate %ld: %llu bytes at offset %#llx (physical %#llx), ping %ld reply %llu, mmap %s", r,
           (unsigned long long)a.size, (unsigned long long)a.offset, (unsigned long long)a.phys_addr, pr,
           (unsigned long long)reply, m == MAP_FAILED ? strerror(errno) : "ok");
  result(!r && a.size >= 256 && a.offset && a.phys_addr > a.offset && !pr && !reply && m != MAP_FAILED,
         "a block, as gralloc allocates a buffer's memory", d);
  if (m == MAP_FAILED) return 1;

  // Another process maps the same block through its copy of the fd (the
  // mapper, given the buffer's handle), sees what this one wrote and writes back.
  memset(m, 0x5a, a.size);
  pid_t pid = fork();
  if (pid == 0) {
    unsigned char *c = mmap(NULL, a.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, (off_t)a.offset);
    if (c == MAP_FAILED || c[0] != 0x5a || c[a.size - 1] != 0x5a) _exit(1);
    c[0] = 0xa5;
    _exit(0);
  }
  int st = -1;
  if (pid > 0) waitpid(pid, &st, 0);
  snprintf(d, sizeof d, "the other process %s, wrote back %#x", WIFEXITED(st) && !WEXITSTATUS(st) ? "saw it" : "did not",
           m[0]);
  result(WIFEXITED(st) && !WEXITSTATUS(st) && m[0] == 0xa5, "...and another process shares it through the fd", d);

  // hostFree(): the host told, the block unmapped and given back (twice: an error).
  munmap(m, a.size);
  pr = as_ping(fd, a.offset, 0, 2 /* unallocate */, &reply);
  uint64_t off = a.offset;
  r = ioctl(fd, AS_DEALLOCATE_BLOCK, &off) < 0 ? -errno : 0;
  long again = ioctl(fd, AS_DEALLOCATE_BLOCK, &off) < 0 ? -errno : 0;
  int other = open("/dev/goldfish_address_space", O_RDWR | O_CLOEXEC);
  uint64_t oreply = 0;
  long o = other < 0 ? -errno : as_ping(other, 0, 0, 1 /* media: no host for it */, &oreply);
  snprintf(d, sizeof d, "ping %ld reply %llu, deallocate %ld, again %ld; another subdevice: %ld", pr,
           (unsigned long long)reply, r, again, o);
  result(!pr && !reply && !r && again == -EINVAL && o < 0, "freeing it; subdevices without a host are refused", d);
  if (other >= 0) close(other);
  close(fd);
  return fails != 0;
}

// ---- a buffer the CPU drew, to the renderer ---------------------------------------
// What goldfish-opengl's mapper3 does when a process unlocks a buffer it
// wrote with the CPU: the pixels stay in the buffer's address space block,
// and rcUpdateColorBufferDMA gives the renderer the block's physical address
// (the mapper's base, learned from a small probe block, plus the buffer's
// offset), which the renderer reads from this process (render/mos_render.cpp,
// docs/M5.md). rcReadColorBuffer then reads the color buffer back through the
// pipe, as a lock for reading does. The renderControl calls are encoded here
// by hand: opcode, total size, the arguments; no checksums.
static int io_all(int fd, void *p, size_t n, int wr) {
  unsigned char *q = p;
  while (n) {
    ssize_t r = wr ? write(fd, q, n) : read(fd, q, n);
    if (r < 0 && errno == EINTR) continue;
    if (r <= 0) return -1;
    q += r;
    n -= (size_t)r;
  }
  return 0;
}

static unsigned char *put32(unsigned char *q, uint32_t v) { memcpy(q, &v, 4); return q + 4; }

// One call: its arguments (32-bit words, then a 64-bit one and its
// trailing words if paddr), and the reply's size.
static int rc_call(int gl, uint32_t op, const uint32_t *arg, int n, const uint64_t *paddr, uint32_t tail, void *reply,
                   size_t rn) {
  unsigned char cmd[64], *q = cmd + 8;
  for (int i = 0; i < n; i++) q = put32(q, arg[i]);
  if (paddr) {
    memcpy(q, paddr, 8);
    q = put32(q + 8, tail);
  }
  put32(put32(cmd, op), (uint32_t)(q - cmd));
  return io_all(gl, cmd, (size_t)(q - cmd), 1) || (rn && io_all(gl, reply, rn, 0)) ? -1 : 0;
}

static int dma_check(void) {
  enum { W = 64, H = 32, SIZE = W * H * 4 };
  enum { RGBA = 0x1908, UBYTE = 0x1401, CLOSE = 10014, READ = 10023, UPDATE_DMA = 10034, CREATE_DMA = 10035 };
  char d[256];
  uint64_t reply = 1;
  // The mapper's probe: the device's physical base (an address less its offset).
  int probe = open("/dev/goldfish_address_space", O_RDWR | O_CLOEXEC);
  struct as_allocate pa = {.size = 256};
  long r = probe < 0 ? -errno : as_ping(probe, 0, 0, 5, &reply);
  if (!r) r = ioctl(probe, AS_ALLOCATE_BLOCK, &pa) < 0 ? -errno : 0;
  uint64_t base = pa.phys_addr - pa.offset;
  // The buffer: a block of its own open, drawn with the CPU.
  int fd = open("/dev/goldfish_address_space", O_RDWR | O_CLOEXEC);
  struct as_allocate a = {.size = SIZE};
  if (!r) r = fd < 0 ? -errno : as_ping(fd, 0, 0, 5, &reply);
  if (!r) r = ioctl(fd, AS_ALLOCATE_BLOCK, &a) < 0 ? -errno : 0;
  if (!r) r = as_ping(fd, a.offset, a.size, 1, &reply);
  // Mapped as goldfish-opengl maps it: PROT_WRITE only.
  unsigned char *m = r ? MAP_FAILED : mmap(NULL, SIZE, PROT_WRITE, MAP_SHARED, fd, (off_t)a.offset);
  if (m == MAP_FAILED) {
    snprintf(d, sizeof d, "the blocks: %s", strerror(r ? (int)-r : errno));
    result(0, "a buffer the CPU drew reaches the renderer by its address (rcUpdateColorBufferDMA)", d);
    return 1;
  }
  static unsigned char drawn[SIZE];
  for (int i = 0; i < SIZE; i++) m[i] = drawn[i] = (unsigned char)(i * 7 + i / 256 + 13);
  uint64_t paddr = base + a.offset;

  // The renderer, as the guest's GL connects (the client flags first).
  int gl = open("/dev/goldfish_pipe", O_RDWR | O_CLOEXEC);
  uint32_t flags = 0, cb = 0;
  int32_t updated = -1;
  static unsigned char back[SIZE];
  int ok = gl >= 0 && !io_all(gl, "pipe:opengles", sizeof "pipe:opengles", 1) && !io_all(gl, &flags, 4, 1);
  uint32_t create[] = {W, H, RGBA, 0 /* FRAMEWORK_FORMAT_GL_COMPATIBLE */};
  ok = ok && !rc_call(gl, CREATE_DMA, create, 4, NULL, 0, &cb, 4) && cb;
  uint32_t rect[] = {cb, 0, 0, W, H, RGBA, UBYTE};
  ok = ok && !rc_call(gl, UPDATE_DMA, rect, 7, &paddr, SIZE, &updated, 4);
  uint32_t read_args[] = {cb, 0, 0, W, H, RGBA, UBYTE, SIZE};
  ok = ok && !rc_call(gl, READ, read_args, 8, NULL, 0, back, SIZE);
  int same = 0;
  for (int i = 0; ok && i < SIZE; i++) same += back[i] == drawn[i];
  if (ok) rc_call(gl, CLOSE, &cb, 1, NULL, 0, NULL, 0);
  snprintf(d, sizeof d, "block at %#llx; color buffer %u, update %d, read back %d of %d bytes as drawn%s", (unsigned long long)paddr,
           cb, updated, same, SIZE, ok ? "" : " (the renderer's connection failed)");
  result(ok && updated == 0 && same == SIZE, "a buffer the CPU drew reaches the renderer by its address (rcUpdateColorBufferDMA)",
         d);
  if (gl >= 0) close(gl);
  munmap(m, SIZE);
  close(fd);
  close(probe);
  return fails != 0;
}

// ---- the VM's bpf maps and programs (bpf(2), emulated) -------------------------
// bpfloader creates netd's maps (hash and array, some per CPU) and pins them
// in /sys/fs/bpf; netd and system_server open the pins and read and write
// the maps, each seeing the others' changes; netd attaches the programs
// bpfloader pinned to the cgroup v2 root.
static long sys_bpf(int cmd, union bpf_attr *a) { return syscall(__NR_bpf, cmd, a, sizeof *a); }
static long bpf_err(long r) { return r < 0 ? -errno : r; }
static long map_new(uint32_t type, uint32_t ks, uint32_t vs, uint32_t n, const char *name) {
  union bpf_attr a;
  memset(&a, 0, sizeof a);
  a.map_type = type;
  a.key_size = ks;
  a.value_size = vs;
  a.max_entries = n;
  strncpy(a.map_name, name, sizeof a.map_name - 1);
  return bpf_err(sys_bpf(BPF_MAP_CREATE, &a));
}
static long map_op(int cmd, long fd, const void *k, void *v, uint64_t flags) {
  union bpf_attr a;
  memset(&a, 0, sizeof a);
  a.map_fd = (uint32_t)fd;
  a.key = (uint64_t)(uintptr_t)k;
  a.value = (uint64_t)(uintptr_t)v;
  a.flags = flags;
  return bpf_err(sys_bpf(cmd, &a));
}
static long map_next(long fd, const void *k, void *next) {
  union bpf_attr a;
  memset(&a, 0, sizeof a);
  a.map_fd = (uint32_t)fd;
  a.key = (uint64_t)(uintptr_t)k;
  a.next_key = (uint64_t)(uintptr_t)next;
  return bpf_err(sys_bpf(BPF_MAP_GET_NEXT_KEY, &a));
}
static long obj_pin(long fd, const char *path) {
  union bpf_attr a;
  memset(&a, 0, sizeof a);
  a.bpf_fd = (uint32_t)fd;
  a.pathname = (uint64_t)(uintptr_t)path;
  return bpf_err(sys_bpf(BPF_OBJ_PIN, &a));
}
static long obj_get(const char *path) {
  union bpf_attr a;
  memset(&a, 0, sizeof a);
  a.pathname = (uint64_t)(uintptr_t)path;
  return bpf_err(sys_bpf(BPF_OBJ_GET, &a));
}

// ---- a mount namespace of its own, as zygote isolates an app's data -------------
// Zygote (Android 12, com_android_internal_os_Zygote.cpp): unshare, / made a
// slave, then for webview_zygote (and apps with data isolation) a tmpfs on
// /data/data, /data/user and /data/user_de, /data/user/0 made in it (where
// init's bind mount was), and the app's own directories bound in. The child
// does that on a directory here; its child must see the same, and the parent
// none of it.
static int count_entries(const char *dir) {
  DIR *dp = opendir(dir);
  if (!dp) return -1;
  int n = 0;
  struct dirent *e;
  while ((e = readdir(dp)))
    if (strcmp(e->d_name, ".") && strcmp(e->d_name, "..")) n++;
  closedir(dp);
  return n;
}
static void touch(const char *p) {
  int fd = open(p, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
  if (fd >= 0) close(fd);
}
static int ns_check(void) {
  static const char dir[] = "/data/local/tmp/mos-ns", vsrc[] = "/data/local/tmp/mos-ns-v",
                    bsrc[] = "/data/local/tmp/mos-ns-b", v[] = "/data/local/tmp/mos-ns/v",
                    dd[] = "/data/local/tmp/mos-ns/d";
  char d[768], c1[384] = "", c2[128] = "";
  mkdir(dir, 0755);
  mkdir(vsrc, 0755);
  mkdir(bsrc, 0755);
  mkdir(v, 0755);
  touch("/data/local/tmp/mos-ns/a");
  touch("/data/local/tmp/mos-ns-v/vf");
  touch("/data/local/tmp/mos-ns-b/b");
  // A mount of the VM's under the directory, as init's /data/data on /data/user/0.
  int vb = mount(vsrc, v, NULL, MS_BIND, NULL);
  int up[2], down[2];
  if (pipe2(up, O_CLOEXEC) || pipe2(down, O_CLOEXEC)) return 1;
  pid_t c = fork();
  if (c == 0) {
    char lt[64] = "";
    int un = unshare(CLONE_NEWNS);
    int sl = mount("rootfs", "/", NULL, MS_SLAVE | MS_REC, NULL);
    int tm = mount("tmpfs", dir, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "uid=0,gid=0,mode=0751");
    int n = count_entries(dir);
    int sy = symlink("/data/data", v);  // zygote's /data/user/0
    int sy_err = errno;
    int mk = mkdir(dd, 0751);
    int bm = mount(bsrc, dd, NULL, MS_BIND, NULL);
    int b = access("/data/local/tmp/mos-ns/d/b", F_OK) == 0;
    pid_t g = fork();
    if (g == 0) {
      ssize_t l = readlink(v, lt, sizeof lt - 1);
      _exit(access("/data/local/tmp/mos-ns/d/b", F_OK) == 0 && l == 10 && !memcmp(lt, "/data/data", 10) ? 0 : 1);
    }
    int gs = -1;
    waitpid(g, &gs, 0);
    int len = snprintf(c1, sizeof c1,
                       "unshare %d, / slave %d, tmpfs %d: %d entries; symlink where the VM's mount was %d%s%s, mkdir %d, "
                       "bind in it %d: sees its file %d; its child sees the same %d",
                       un, sl, tm, n, sy, sy ? "/" : "", sy ? strerror(sy_err) : "", mk, bm, b,
                       WIFEXITED(gs) && WEXITSTATUS(gs) == 0);
    if (write(up[1], c1, (size_t)len + 1) < 0) _exit(2);
    char go;
    if (read(down[0], &go, 1) != 1) _exit(2);
    int um = umount2(dir, 0);
    len = snprintf(c2, sizeof c2, "umount %d: the directory again %d (a: %d)", um,
                   access("/data/local/tmp/mos-ns/a", F_OK) == 0 && access("/data/local/tmp/mos-ns/v/vf", F_OK) == 0,
                   access("/data/local/tmp/mos-ns/a", F_OK) == 0);
    if (write(up[1], c2, (size_t)len + 1) < 0) _exit(2);
    _exit(un || sl || tm || n || sy || mk || bm || !b || !WIFEXITED(gs) || WEXITSTATUS(gs) || um ? 1 : 0);
  }
  if (read(up[0], c1, sizeof c1) <= 0) snprintf(c1, sizeof c1, "(the child said nothing)");
  // Meanwhile, outside: the directory as it was.
  int pa = access("/data/local/tmp/mos-ns/a", F_OK) == 0, pv = access("/data/local/tmp/mos-ns/v/vf", F_OK) == 0,
      pd = access(dd, F_OK) == 0;
  char go = 1;
  if (write(down[1], &go, 1) != 1) return 1;
  if (read(up[0], c2, sizeof c2) <= 0) snprintf(c2, sizeof c2, "(the child said nothing)");
  int cs = -1;
  waitpid(c, &cs, 0);
  snprintf(d, sizeof d, "VM bind %d; child: %s; outside meanwhile: its file %d, the VM's mount %d, none of the child's %d; child: %s",
           vb, c1, pa, pv, !pd, c2);
  result(vb == 0 && WIFEXITED(cs) && WEXITSTATUS(cs) == 0 && pa && pv && !pd && strstr(c2, "again 1"),
         "a mount namespace of its own, as zygote isolates an app's data (tmpfs, then its own mounts)", d);
  umount2(v, 0);
  unlink("/data/local/tmp/mos-ns-v/vf");
  unlink("/data/local/tmp/mos-ns-b/b");
  unlink("/data/local/tmp/mos-ns/a");
  rmdir(v);
  rmdir(dir);
  rmdir(vsrc);
  rmdir(bsrc);
  return fails ? 1 : 0;
}

static int bpf_check(void) {
  char d[512];
  static const char pin[] = "/sys/fs/bpf/map_mos_test_stats", ppin[] = "/sys/fs/bpf/prog_mos_test_egress";
  unlink(pin);
  unlink(ppin);

  // A hash map, as netd's statistics maps: key 8 bytes, value 16, 4 entries.
  long fd = map_new(BPF_MAP_TYPE_HASH, 8, 16, 4, "mos_test_stats");
  int cloexec = fd >= 0 && (fcntl((int)fd, F_GETFD) & FD_CLOEXEC);
  snprintf(d, sizeof d, "BPF_MAP_CREATE %ld%s%s", fd, fd < 0 ? "/" : "", fd < 0 ? strerror((int)-fd) : cloexec ? ", close-on-exec" : ", not close-on-exec");
  result(fd >= 0 && cloexec, "the VM has bpf maps (a hash map, as bpfloader creates netd's)", d);
  if (fd < 0) return 1;
  uint64_t k[6] = {11, 22, 33, 44, 55, 66};
  uint64_t v[2], got[2] = {0, 0};
  long up = 0;
  for (int i = 0; i < 4; i++) {
    v[0] = k[i] * 100;
    v[1] = k[i] * 1000;
    up |= map_op(BPF_MAP_UPDATE_ELEM, fd, &k[i], v, BPF_NOEXIST);
  }
  long full = map_op(BPF_MAP_UPDATE_ELEM, fd, &k[4], v, BPF_ANY);
  long exists = map_op(BPF_MAP_UPDATE_ELEM, fd, &k[1], v, BPF_NOEXIST);
  long missing = map_op(BPF_MAP_UPDATE_ELEM, fd, &k[5], v, BPF_EXIST);
  long look = map_op(BPF_MAP_LOOKUP_ELEM, fd, &k[2], got, 0);
  long nolook = map_op(BPF_MAP_LOOKUP_ELEM, fd, &k[5], got + 0, 0);
  snprintf(d, sizeof d, "4 updates %ld, a 5th %ld, NOEXIST on one there %ld, EXIST on one not %ld; lookup %ld: %llu %llu; missing %ld",
           up, full, exists, missing, look, (unsigned long long)got[0], (unsigned long long)got[1], nolook);
  result(!up && full == -E2BIG && exists == -EEXIST && missing == -ENOENT && !look && got[0] == 3300 && got[1] == 33000 &&
             nolook == -ENOENT,
         "...updates and lookups answer as the kernel's (full, exists, missing)", d);
  long del = map_op(BPF_MAP_DELETE_ELEM, fd, &k[0], NULL, 0);
  long del2 = map_op(BPF_MAP_DELETE_ELEM, fd, &k[0], NULL, 0);
  long after = map_op(BPF_MAP_UPDATE_ELEM, fd, &k[4], v, BPF_ANY);
  uint64_t key, sum = 0;
  int n = 0;
  long r = map_next(fd, NULL, &key);
  while (r == 0 && n < 10) {
    sum += key;
    n++;
    uint64_t cur = key;
    r = map_next(fd, &cur, &key);
  }
  snprintf(d, sizeof d, "delete %ld, again %ld, then an update %ld; GET_NEXT_KEY walks %d keys (sum %llu), ends %ld", del, del2,
           after, n, (unsigned long long)sum, r);
  result(!del && del2 == -ENOENT && !after && n == 4 && sum == 22 + 33 + 44 + 55 && r == -ENOENT,
         "...deleting frees an entry; GET_NEXT_KEY walks every key (netd's map iteration)", d);

  // Pinned, then opened by its path from another process, which writes a
  // value this one reads (netd and system_server sharing a map).
  long p = obj_pin(fd, pin);
  long pe = obj_pin(fd, pin);
  long other = obj_pin(fd, "/data/local/tmp/mos-not-bpffs");
  struct statfs sfs;
  memset(&sfs, 0, sizeof sfs);
  int sf = statfs("/sys/fs/bpf", &sfs);
  pid_t pid = fork();
  if (pid == 0) {
    long cfd = obj_get(pin);
    uint64_t ck = 33, cv[2] = {7, 77};
    _exit(cfd < 0 ? 2 : map_op(BPF_MAP_UPDATE_ELEM, cfd, &ck, cv, BPF_EXIST) ? 3 : 0);
  }
  int stc = -1;
  if (pid > 0) waitpid(pid, &stc, 0);
  got[0] = got[1] = 0;
  look = map_op(BPF_MAP_LOOKUP_ELEM, fd, &k[2], got, 0);
  snprintf(d, sizeof d, "pin %ld, again %ld, outside bpffs %ld; bpffs statfs %d, magic %#lx; the other process exited %d; reads %llu %llu",
           p, pe, other, sf, (unsigned long)sfs.f_type, WIFEXITED(stc) ? WEXITSTATUS(stc) : -1, (unsigned long long)got[0],
           (unsigned long long)got[1]);
  result(!p && pe == -EEXIST && other == -EPERM && !sf && sfs.f_type == 0xcafe4a11 && WIFEXITED(stc) && !WEXITSTATUS(stc) &&
             !look && got[0] == 7 && got[1] == 77,
         "...pinned in /sys/fs/bpf; another process opens the pin and its writes are seen", d);
  struct bpf_map_info mi;
  memset(&mi, 0, sizeof mi);
  union bpf_attr ia;
  memset(&ia, 0, sizeof ia);
  ia.info.bpf_fd = (uint32_t)fd;
  ia.info.info_len = sizeof mi;
  ia.info.info = (uint64_t)(uintptr_t)&mi;
  long ir = bpf_err(sys_bpf(BPF_OBJ_GET_INFO_BY_FD, &ia));
  snprintf(d, sizeof d, "%ld: type %u, key %u, value %u, entries %u, name \"%s\", id %u", ir, mi.type, mi.key_size, mi.value_size,
           mi.max_entries, mi.name, mi.id);
  result(!ir && mi.type == BPF_MAP_TYPE_HASH && mi.key_size == 8 && mi.value_size == 16 && mi.max_entries == 4 &&
             !strcmp(mi.name, "mos_test_stats") && mi.id,
         "...BPF_OBJ_GET_INFO_BY_FD describes it", d);
  close((int)fd);
  unlink(pin);

  // An array (netd's configuration map), and a per-CPU array (a value per
  // possible CPU, as system_server's time-in-state maps).
  long afd = map_new(BPF_MAP_TYPE_ARRAY, 4, 4, 3, "mos_test_conf");
  uint32_t i0 = 0, i2 = 2, i3 = 3, val = 0xdead, out = 1;
  long a0 = map_op(BPF_MAP_LOOKUP_ELEM, afd, &i0, &out, 0);
  uint32_t first = out;
  long au = map_op(BPF_MAP_UPDATE_ELEM, afd, &i2, &val, BPF_ANY);
  long al = map_op(BPF_MAP_LOOKUP_ELEM, afd, &i2, &out, 0);
  long aout = map_op(BPF_MAP_UPDATE_ELEM, afd, &i3, &val, BPF_ANY);
  long ad = map_op(BPF_MAP_DELETE_ELEM, afd, &i0, NULL, 0);
  long cpus = sysconf(_SC_NPROCESSORS_CONF);
  long pfd = map_new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 2, "mos_test_pcpu");
  uint64_t pv[1024];
  for (long c = 0; c < cpus && c < 1024; c++) pv[c] = (uint64_t)(c + 1);
  long pu = map_op(BPF_MAP_UPDATE_ELEM, pfd, &i0, pv, BPF_ANY);
  memset(pv, 0, sizeof pv);
  long pl = map_op(BPF_MAP_LOOKUP_ELEM, pfd, &i0, pv, 0);
  snprintf(d, sizeof d, "array: lookup %ld (%#x), update %ld, read back %ld (%#x), out of range %ld, delete %ld; per CPU (%ld CPUs): %ld %ld, last %llu",
           a0, first, au, al, out, aout, ad, cpus, pu, pl, cpus > 0 && cpus <= 1024 ? (unsigned long long)pv[cpus - 1] : 0ull);
  result(afd >= 0 && !a0 && !first && !au && !al && out == 0xdead && aout == -E2BIG && ad == -EINVAL && pfd >= 0 && !pu && !pl &&
             cpus > 0 && cpus <= 1024 && pv[cpus - 1] == (uint64_t)cpus,
         "array maps start zeroed; per-CPU values come one per possible CPU", d);
  if (afd >= 0) close((int)afd);
  if (pfd >= 0) close((int)pfd);

  // A program (r0 = 1; exit), pinned, opened again and attached to the
  // cgroup v2 root as netd attaches its own; never run.
  struct bpf_insn insns[] = {
      {.code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .imm = 1},
      {.code = BPF_JMP | BPF_EXIT},
  };
  union bpf_attr la;
  memset(&la, 0, sizeof la);
  char log[64] = "x";
  la.prog_type = BPF_PROG_TYPE_CGROUP_SKB;
  la.insn_cnt = 2;
  la.insns = (uint64_t)(uintptr_t)insns;
  la.license = (uint64_t)(uintptr_t) "Apache 2.0";
  la.log_level = 1;
  la.log_size = sizeof log;
  la.log_buf = (uint64_t)(uintptr_t)log;
  la.expected_attach_type = BPF_CGROUP_INET_EGRESS;
  strncpy(la.prog_name, "mos_egress", sizeof la.prog_name - 1);
  long prog = bpf_err(sys_bpf(BPF_PROG_LOAD, &la));
  long pp = prog >= 0 ? obj_pin(prog, ppin) : prog;
  long again = obj_get(ppin);
  int cg = open("/", O_DIRECTORY | O_RDONLY | O_CLOEXEC);
  union bpf_attr aa;
  memset(&aa, 0, sizeof aa);
  aa.target_fd = (uint32_t)cg;
  aa.attach_bpf_fd = (uint32_t)again;
  aa.attach_type = BPF_CGROUP_INET_EGRESS;
  long at = bpf_err(sys_bpf(BPF_PROG_ATTACH, &aa));
  aa.attach_bpf_fd = (uint32_t)cg;  // not a program
  long bad = bpf_err(sys_bpf(BPF_PROG_ATTACH, &aa));
  snprintf(d, sizeof d, "load %ld (log \"%s\"), pin %ld, open the pin %ld, attach %ld; attach a non-program %ld", prog, log, pp,
           again, at, bad);
  result(prog >= 0 && !pp && again >= 0 && !at && bad == -EINVAL,
         "programs load, pin and attach to the cgroup v2 root (kept, never run)", d);
  if (cg >= 0) close(cg);
  if (again >= 0) close((int)again);
  if (prog >= 0) close((int)prog);
  unlink(ppin);

  // netd swaps its traffic statistics maps and then waits for the programs
  // using the old one: it opens a PF_KEY socket and closes it, as the
  // kernel's close of one calls synchronize_rcu() (BpfUtils.cpp). An error
  // there is an exception in system_server.
  int pk = socket(AF_KEY, SOCK_RAW | SOCK_CLOEXEC, PF_KEY_V2);
  int pke = pk < 0 ? errno : 0;
  int pkc = pk >= 0 ? close(pk) : -1;
  snprintf(d, sizeof d, "socket %s, close %d", pk >= 0 ? "ok" : strerror(pke), pkc);
  result(pk >= 0 && pkc == 0, "netd's wait after a map swap (a PF_KEY socket, opened and closed)", d);
  return fails != 0;
}

// ---- what netd needs from the kernel, as a guest process gets it ---------------
// Android 12's netd (system/netd/server: main.cpp, Controllers.cpp,
// TrafficController.cpp, NetlinkManager.cpp, NFLogListener.cpp) exits if any
// of these fail: the bpf maps bpfloader pins, attaching its programs to the
// cgroup v2 root, the list of interfaces, a uevent and a route netlink socket
// bound to their groups, a netfilter netlink socket for NFLOG; and the
// framework expects iptables, ip rules and routes, socket marks and
// /proc/sys/net to work. Each line says what this process got.
static void info(const char *what, const char *d) {
  printf("  [INFO] netd needs: %s: %s\n", what, d);
  fflush(stdout);
}
static const char *res(long r, char *b, size_t n) {
  if (r >= 0) snprintf(b, n, "ok");
  else snprintf(b, n, "%s", strerror((int)-r));
  return b;
}

// A request on a netlink socket, the replies read until DONE or an error
// (1 s at most). Returns the number of data messages, or -errno (the kernel's
// NLMSG_ERROR, or a failed send).
static long nl_ask(int fd, struct nlmsghdr *req) {
  struct sockaddr_nl k = {.nl_family = AF_NETLINK};
  if (sendto(fd, req, req->nlmsg_len, 0, (struct sockaddr *)&k, sizeof k) < 0) return -errno;
  long n = 0;
  char buf[16384] __attribute__((aligned(4)));
  for (;;) {
    ssize_t got = recv(fd, buf, sizeof buf, 0);
    if (got < 0) return errno == EAGAIN ? (n ? n : -ETIMEDOUT) : -errno;
    for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (size_t)got); h = NLMSG_NEXT(h, got)) {
      if (h->nlmsg_type == NLMSG_DONE) return n;
      if (h->nlmsg_type == NLMSG_ERROR) {
        int e = ((struct nlmsgerr *)NLMSG_DATA(h))->error;
        return e ? e : n;
      }
      n++;
    }
  }
}

// A netlink socket as netd's NetlinkManager::setupSocket opens one: receive
// buffer (SO_RCVBUFFORCE, else SO_RCVBUF), SO_PASSCRED, bound to groups.
static int nl_setup(int proto, unsigned groups, char *d, size_t n) {
  char e1[64], e2[64], e3[64], e4[64];
  int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, proto);
  if (fd < 0) {
    snprintf(d, n, "socket: %s", strerror(errno));
    return -1;
  }
  int sz = 64 * 1024, on = 1;
  long force = setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &sz, sizeof sz) ? -errno : 0;
  long plain = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &sz, sizeof sz) ? -errno : 0;
  long cred = setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &on, sizeof on) ? -errno : 0;
  struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = groups};
  long b = bind(fd, (struct sockaddr *)&a, sizeof a) ? -errno : 0;
  snprintf(d, n, "socket ok, SO_RCVBUFFORCE %s, SO_RCVBUF %s, SO_PASSCRED %s, bind to groups %#x %s",
           res(force, e1, sizeof e1), res(plain, e2, sizeof e2), res(cred, e3, sizeof e3), groups,
           res(b, e4, sizeof e4));
  struct timeval tv = {.tv_sec = 1};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  return fd;
}

static int net(void) {
  char d[512], e1[64], e2[64], e3[64];

  // bpfloader's maps, netd's TrafficController::initMaps.
  union bpf_attr ba;
  memset(&ba, 0, sizeof ba);
  ba.map_type = BPF_MAP_TYPE_HASH;
  ba.key_size = 8;
  ba.value_size = 8;
  ba.max_entries = 16;
  long r = syscall(__NR_bpf, BPF_MAP_CREATE, &ba, sizeof ba);
  long bpf_err = r < 0 ? -errno : 0;
  if (r >= 0) close((int)r);
  memset(&ba, 0, sizeof ba);
  ba.pathname = (uint64_t)(uintptr_t) "/sys/fs/bpf/map_netd_cookie_tag_map";
  r = syscall(__NR_bpf, BPF_OBJ_GET, &ba, sizeof ba);
  long get_err = r < 0 ? -errno : 0;
  if (r >= 0) close((int)r);
  snprintf(d, sizeof d, "BPF_MAP_CREATE (hash) %s; BPF_OBJ_GET of netd's cookie map %s", res(bpf_err, e1, sizeof e1),
           res(get_err, e2, sizeof e2));
  info("bpf maps (bpf(2))", d);

  // NetlinkManager::start: uevents and route events (fatal), NFLOG quota and
  // the strict-mode netfilter socket (logged).
  int fd = nl_setup(NETLINK_KOBJECT_UEVENT, 0xffffffff, d, sizeof d);
  info("a uevent netlink socket (NETLINK_KOBJECT_UEVENT)", d);
  if (fd >= 0) close(fd);
  unsigned rgroups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE |
                     (1u << (RTNLGRP_ND_USEROPT - 1));
  fd = nl_setup(NETLINK_ROUTE, rgroups, d, sizeof d);
  info("a route netlink socket, bound to netd's groups (NETLINK_ROUTE)", d);
  if (fd >= 0) close(fd);
  fd = nl_setup(NETLINK_NETFILTER, 0, d, sizeof d);
  info("netd's strict-mode netfilter socket (NETLINK_NETFILTER)", d);
  if (fd >= 0) close(fd);

  // The interfaces: the route netlink dumps (if_nameindex, getifaddrs), then
  // what netd's RouteController changes (ip rules): a rule that isn't there
  // is deleted, so the kernel says ENOENT if it allows the request at all.
  fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd >= 0) {
    struct timeval tv = {.tv_sec = 1};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct {
      struct nlmsghdr h;
      struct ifinfomsg i;
    } link = {.h = {.nlmsg_len = sizeof link, .nlmsg_type = RTM_GETLINK, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 1},
              .i = {.ifi_family = AF_UNSPEC}};
    long links = nl_ask(fd, &link.h);
    struct {
      struct nlmsghdr h;
      struct ifaddrmsg a;
    } addr = {.h = {.nlmsg_len = sizeof addr, .nlmsg_type = RTM_GETADDR, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 2},
              .a = {.ifa_family = AF_UNSPEC}};
    long addrs = nl_ask(fd, &addr.h);
    struct {
      struct nlmsghdr h;
      struct fib_rule_hdr f;
      struct rtattr pa;
      uint32_t prio;
    } rule = {.h = {.nlmsg_len = sizeof rule, .nlmsg_type = RTM_DELRULE, .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK, .nlmsg_seq = 3},
              .f = {.family = AF_INET, .action = FR_ACT_TO_TBL},
              .pa = {.rta_len = RTA_LENGTH(sizeof(uint32_t)), .rta_type = FRA_PRIORITY},
              .prio = 31987};
    long del = nl_ask(fd, &rule.h);
    char l[64], a[64];
    if (links >= 0) snprintf(l, sizeof l, "%ld", links); else res(links, l, sizeof l);
    if (addrs >= 0) snprintf(a, sizeof a, "%ld", addrs); else res(addrs, a, sizeof a);
    snprintf(d, sizeof d, "RTM_GETLINK dump: %s; RTM_GETADDR dump: %s; RTM_DELRULE of a rule that isn't there: %s", l, a,
             res(del, e1, sizeof e1));
    close(fd);
  } else {
    snprintf(d, sizeof d, "socket: %s", strerror(errno));
  }
  info("the interfaces and ip rules, over route netlink", d);
  struct ifaddrs *ifa = NULL;
  int gi = getifaddrs(&ifa);
  int nifa = 0;
  for (struct ifaddrs *i = ifa; i; i = i->ifa_next) nifa++;
  if (ifa) freeifaddrs(ifa);
  char names[200] = "";
  DIR *dir = opendir("/sys/class/net");
  int dir_err = dir ? 0 : errno;
  struct dirent *de;
  while (dir && (de = readdir(dir))) {
    if (de->d_name[0] == '.') continue;
    if (names[0]) strncat(names, ",", sizeof names - strlen(names) - 1);
    strncat(names, de->d_name, sizeof names - strlen(names) - 1);
  }
  if (dir) closedir(dir);
  snprintf(d, sizeof d, "getifaddrs %s (%d entries); /sys/class/net %s%s%s%s; if_nametoindex(lo) %u",
           gi ? strerror(errno) : "ok", nifa, dir ? "lists " : "", dir ? names : strerror(dir_err),
           dir && !names[0] ? "(nothing)" : "", "", if_nametoindex("lo"));
  info("the interfaces, as netd's InterfaceController and bionic list them", d);

  // NFLogListener (fatal): a netfilter netlink socket, then NFLOG's
  // configuration, asked with an ACK. netd sends PF_UNBIND first; this sends
  // UNBIND for a group no one uses, which the kernel checks the same way
  // (CAP_NET_ADMIN) and which changes nothing if allowed (it answers ENODEV).
  fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_NETFILTER);
  if (fd >= 0) {
    int on = 1;
    long ts = setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &on, sizeof on) ? -errno : 0;
    struct sockaddr_nl a = {.nl_family = AF_NETLINK};
    long b = bind(fd, (struct sockaddr *)&a, sizeof a) ? -errno : 0;
    int fl = fcntl(fd, F_GETFL);
    fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    struct timeval tv = {.tv_sec = 1};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct {
      struct nlmsghdr h;
      struct nfgenmsg g;
      struct nlattr a;
      struct nfulnl_msg_config_cmd c;
      uint8_t pad[3];
    } cfg = {.h = {.nlmsg_len = sizeof cfg, .nlmsg_type = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG,
                   .nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK, .nlmsg_seq = 4},
             .g = {.nfgen_family = AF_UNSPEC, .version = NFNETLINK_V0, .res_id = htons(65001)},
             .a = {.nla_len = NLA_HDRLEN + sizeof(struct nfulnl_msg_config_cmd), .nla_type = NFULA_CFG_CMD},
             .c = {.command = NFULNL_CFG_CMD_UNBIND}};
    long ack = nl_ask(fd, &cfg.h);
    snprintf(d, sizeof d, "socket ok, SO_TIMESTAMP %s, bind %s, NFLOG configuration (UNBIND of an unused group) answered %s", res(ts, e1, sizeof e1),
             res(b, e2, sizeof e2), res(ack, e3, sizeof e3));
    close(fd);
  } else {
    snprintf(d, sizeof d, "socket: %s", strerror(errno));
  }
  info("NFLOG, for netd's wakeup and quota alerts (NETLINK_NETFILTER)", d);

  // NFLogListener as netd makes it (makeNFLogListener): its first
  // configuration, PF_UNBIND, sent to the kernel with no answer asked. netd
  // exits if the send fails.
  fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_NETFILTER);
  if (fd >= 0) {
    int on = 1;
    long ts = setsockopt(fd, SOL_SOCKET, SO_TIMESTAMP, &on, sizeof on) ? -errno : 0;
    struct {
      struct nlmsghdr h;
      struct nfgenmsg g;
      struct nlattr a;
      struct nfulnl_msg_config_cmd c;
      uint8_t pad[3];
    } cfg = {.h = {.nlmsg_len = sizeof cfg, .nlmsg_type = (NFNL_SUBSYS_ULOG << 8) | NFULNL_MSG_CONFIG,
                   .nlmsg_flags = NLM_F_REQUEST},
             .g = {.nfgen_family = AF_UNSPEC, .version = NFNETLINK_V0},
             .a = {.nla_len = NLA_HDRLEN + sizeof(struct nfulnl_msg_config_cmd), .nla_type = NFULA_CFG_CMD},
             .c = {.command = NFULNL_CFG_CMD_PF_UNBIND}};
    struct sockaddr_nl k = {.nl_family = AF_NETLINK};
    long sent = sendto(fd, &cfg, sizeof cfg, 0, (struct sockaddr *)&k, sizeof k);
    snprintf(d, sizeof d, "socket ok, SO_TIMESTAMP %s, PF_UNBIND sent %s", res(ts, e1, sizeof e1),
             sent == (long)sizeof cfg ? "ok" : sent < 0 ? strerror(errno) : "short");
    close(fd);
  } else {
    snprintf(d, sizeof d, "socket: %s", strerror(errno));
  }
  info("NFLogListener, as netd makes it (NETLINK_NETFILTER)", d);

  // TrafficController's listener for socket destroy events, as it makes it:
  // netd dereferences a null listener if it can't have one (docs/M4.md).
  fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_INET_DIAG);
  if (fd >= 0) {
    struct sockaddr_nl a = {.nl_family = AF_NETLINK, .nl_groups = 0xf};  // SKNLGRP_INET{,6}_{TCP,UDP}_DESTROY
    long b = bind(fd, (struct sockaddr *)&a, sizeof a) ? -errno : 0;
    struct sockaddr_nl k = {.nl_family = AF_NETLINK};
    long c = connect(fd, (struct sockaddr *)&k, sizeof k) ? -errno : 0;
    snprintf(d, sizeof d, "socket ok, bind to groups 0xf %s, connect to the kernel %s", res(b, e1, sizeof e1),
             res(c, e2, sizeof e2));
    close(fd);
  } else {
    snprintf(d, sizeof d, "socket: %s", strerror(errno));
  }
  info("its socket destroy listener (NETLINK_INET_DIAG, TrafficController)", d);

  // A sock_diag dump (SockDiag, which destroys sockets) and XfrmController (logged).
  fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_INET_DIAG);
  long diag = fd < 0 ? -errno : 0;
  if (fd >= 0) {
    struct timeval tv = {.tv_sec = 1};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct {
      struct nlmsghdr h;
      struct inet_diag_req_v2 q;
    } q = {.h = {.nlmsg_len = sizeof q, .nlmsg_type = SOCK_DIAG_BY_FAMILY, .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 5},
           .q = {.sdiag_family = AF_INET, .sdiag_protocol = IPPROTO_TCP, .idiag_states = ~0u}};
    diag = nl_ask(fd, &q.h);
    close(fd);
  }
  fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_XFRM);
  long xfrm = fd < 0 ? -errno : 0;
  if (fd >= 0) close(fd);
  char dg[64];
  if (diag >= 0) snprintf(dg, sizeof dg, "%ld sockets", diag); else res(diag, dg, sizeof dg);
  snprintf(d, sizeof d, "sock_diag TCP dump: %s; an xfrm socket: %s", dg, res(xfrm, e1, sizeof e1));
  info("socket destroy events and IPsec (NETLINK_INET_DIAG, NETLINK_XFRM)", d);

  // iptables-restore: netfilter's tables through a raw socket.
  fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
  long raw = fd < 0 ? -errno : 0;
  long gi_err = 1;
  if (fd >= 0) {
    struct {
      char name[32];
      unsigned int valid_hooks, hook_entry[5], underflow[5], num_entries, size;
    } info_ = {.name = "filter"};
    socklen_t len = sizeof info_;
    gi_err = getsockopt(fd, IPPROTO_IP, 64 /* IPT_SO_GET_INFO */, &info_, &len) ? -errno : 0;
    close(fd);
  }
  snprintf(d, sizeof d, "a raw socket %s%s%s", res(raw, e1, sizeof e1), raw ? "" : ", IPT_SO_GET_INFO (filter) ",
           raw ? "" : res(gi_err, e2, sizeof e2));
  info("iptables (a raw socket, IPT_SO_*)", d);

  // Socket marks (netd's fwmark server, the DNS resolver) and binding to
  // an interface; /proc/sys/net, which netd writes at start.
  fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  unsigned mark = 0x10064;
  long m = fd < 0 ? -errno : setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof mark) ? -errno : 0;
  long bd = fd < 0 ? -errno : setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3) ? -errno : 0;
  if (fd >= 0) close(fd);
  snprintf(d, sizeof d, "SO_MARK %s, SO_BINDTODEVICE %s", res(m, e1, sizeof e1), res(bd, e2, sizeof e2));
  info("socket marks and interfaces (setsockopt)", d);
  static const char *const knobs[] = {"/proc/sys/net/ipv4/fwmark_reflect", "/proc/sys/net/ipv6/conf/all/accept_ra",
                                      "/proc/sys/net/ipv4/tcp_fwmark_accept"};
  d[0] = 0;
  for (size_t k = 0; k < sizeof knobs / sizeof *knobs; k++) {
    char v[32] = "";
    int rfd = open(knobs[k], O_RDONLY | O_CLOEXEC);
    int re = rfd < 0 ? errno : 0;
    if (rfd >= 0) {
      ssize_t got = read(rfd, v, sizeof v - 1);
      v[got > 0 ? got : 0] = 0;
      v[strcspn(v, "\n")] = 0;
      close(rfd);
    }
    int wfd = open(knobs[k], O_WRONLY | O_CLOEXEC);
    int we = wfd < 0 ? errno : 0;
    if (wfd >= 0) close(wfd);
    snprintf(d + strlen(d), sizeof d - strlen(d), "%s%s: read %s%s%s, write %s", k ? "; " : "", knobs[k] + 10,
             re ? strerror(re) : "\"", re ? "" : v, re ? "" : "\"", we ? strerror(we) : "ok");
  }
  info("/proc/sys/net", d);
  return 0;
}

// ---- abstract unix socket names (tests/m5.sh) -------------------------------------
static socklen_t abs_addr(struct sockaddr_un *a, const char *name) {
  memset(a, 0, sizeof *a);
  a->sun_family = AF_UNIX;
  size_t n = strlen(name);
  memcpy(a->sun_path + 1, name, n);
  return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n);
}
// An address as text: "@name" for an abstract one, "(none)" for an unbound one.
static const char *abs_text(const struct sockaddr_un *a, socklen_t len, char *out, size_t cap) {
  long k = (long)len - (long)offsetof(struct sockaddr_un, sun_path);
  if (k <= 0) snprintf(out, cap, "(none)");
  else if (a->sun_path[0]) snprintf(out, cap, "%.*s", (int)k, a->sun_path);
  else snprintf(out, cap, "@%.*s", (int)(k - 1), a->sun_path + 1);
  return out;
}
static int abstract_hold(const char *name, int secs) {
  struct sockaddr_un a;
  socklen_t l = abs_addr(&a, name);
  int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (bind(s, (struct sockaddr *)&a, l) || listen(s, 4)) {
    printf("bind @%s: %s\n", name, strerror(errno));
    return 1;
  }
  printf("bound @%s\n", name);
  fflush(stdout);
  sleep((unsigned)secs);
  return 0;
}
static int abstract_check(const char *name) {
  char want[128], got[128], buf[16];
  struct sockaddr_un a, b;
  socklen_t l = abs_addr(&a, name), bl;
  snprintf(want, sizeof want, "@%s", name);
  int srv = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  int r = bind(srv, (struct sockaddr *)&a, l);
  result(r == 0, "bind an abstract name another VM holds", r ? strerror(errno) : want);
  if (r) return 1;
  listen(srv, 4);
  bl = sizeof b;
  r = getsockname(srv, (struct sockaddr *)&b, &bl);
  result(!r && !strcmp(abs_text(&b, bl, got, sizeof got), want), "getsockname: the name as bound", got);
  int again = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  r = bind(again, (struct sockaddr *)&a, l);
  result(r && errno == EADDRINUSE, "a second bind in this VM: EADDRINUSE", r ? strerror(errno) : "bound");
  int c = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  r = connect(c, (struct sockaddr *)&a, l);
  result(r == 0, "connect to it", r ? strerror(errno) : "");
  bl = sizeof b;
  int acc = accept(srv, (struct sockaddr *)&b, &bl);
  result(acc >= 0 && !strcmp(abs_text(&b, bl, got, sizeof got), "(none)"), "accept: the unbound client's address",
         acc >= 0 ? got : strerror(errno));
  bl = sizeof b;
  r = getpeername(c, (struct sockaddr *)&b, &bl);
  result(!r && !strcmp(abs_text(&b, bl, got, sizeof got), want), "getpeername: the server's name", got);
  ssize_t n = write(c, "ping", 4);
  memset(buf, 0, sizeof buf);
  ssize_t m = acc >= 0 ? read(acc, buf, sizeof buf - 1) : -1;
  result(n == 4 && m == 4 && !strcmp(buf, "ping"), "data through it", buf);

  // Datagrams: to a name, and a reply to the address recvfrom gives.
  char n1[100], n2[100];
  snprintf(n1, sizeof n1, "%s.d1", name);
  snprintf(n2, sizeof n2, "%s.d2", name);
  struct sockaddr_un a1, a2, from;
  socklen_t l1 = abs_addr(&a1, n1), l2 = abs_addr(&a2, n2), fl = sizeof from;
  int d1 = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0), d2 = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  int b1 = bind(d1, (struct sockaddr *)&a1, l1), b2 = bind(d2, (struct sockaddr *)&a2, l2);
  n = sendto(d2, "q", 1, 0, (struct sockaddr *)&a1, l1);
  memset(buf, 0, sizeof buf);
  m = recvfrom(d1, buf, sizeof buf - 1, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
  result(!b1 && !b2 && n == 1 && m == 1, "a datagram sent to a name", m == 1 ? buf : strerror(errno));
  n = m == 1 ? sendto(d1, "r", 1, 0, (struct sockaddr *)&from, fl) : -1;
  memset(buf, 0, sizeof buf);
  m = recv(d2, buf, sizeof buf - 1, MSG_DONTWAIT);
  result(n == 1 && m == 1 && buf[0] == 'r', "a reply to the address recvfrom gave", m == 1 ? buf : strerror(errno));

  // An autobound name (the kernel's: 5 hex digits) as getsockname gives it.
  int d3 = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un a3 = {.sun_family = AF_UNIX};
  r = bind(d3, (struct sockaddr *)&a3, sizeof(sa_family_t));
  socklen_t l3 = sizeof a3;
  getsockname(d3, (struct sockaddr *)&a3, &l3);
  abs_text(&a3, l3, got, sizeof got);
  n = sendto(d1, "a", 1, 0, (struct sockaddr *)&a3, l3);
  memset(buf, 0, sizeof buf);
  m = recv(d3, buf, sizeof buf - 1, MSG_DONTWAIT);
  result(!r && strlen(got) == 6 && n == 1 && m == 1, "a datagram to an autobound name, as the kernel chose it", got);
  printf("  (%d failed)\n", fails);
  return fails != 0;
}

int main(int argc, char **argv) {
  self_exe = argv[0];
  if (argc == 2 && !strcmp(argv[1], "egl")) return egl();
  if (argc == 2 && !strcmp(argv[1], "asdev")) return asdev();
  if (argc == 2 && !strcmp(argv[1], "dma")) return dma_check();
  if (argc == 2 && !strcmp(argv[1], "net")) return net();
  if (argc == 2 && !strcmp(argv[1], "bpf")) return bpf_check();
  if (argc == 2 && !strcmp(argv[1], "ns")) return ns_check();
  if (argc == 2 && !strcmp(argv[1], "creds")) return creds();
  if (argc == 3 && !strcmp(argv[1], "abstract")) return abstract_check(argv[2]);
  if (argc == 4 && !strcmp(argv[1], "abstract-hold")) return abstract_hold(argv[2], atoi(argv[3]));
  if (argc == 3 && !strcmp(argv[1], "kernel")) return kdir = argv[2], kernel();
  if (argc == 2 && !strcmp(argv[1], "kernel-after-exec")) return after_exec();
  if (argc != 3 || (strcmp(argv[1], "serve") && strcmp(argv[1], "client"))) {
    fprintf(stderr, "usage: %s serve|client NAME | creds | kernel DIR | egl | asdev | bpf | net\n", argv[0]);
    return 2;
  }
  load_platform_api();
  test_class = AIBinder_Class_define("mos.ITest", on_create, on_destroy, srv_transact);
  cb_class = AIBinder_Class_define("mos.ICallback", on_create, on_destroy, cb_transact);
  return !strcmp(argv[1], "serve") ? serve(argv[2]) : client(argv[2]);
}
