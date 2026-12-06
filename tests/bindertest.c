// mos-bindertest: binder calls between guest processes, through the guest's
// own libbinder (libbinder_ndk) and servicemanager. Run inside the guest
// (tests/m2.sh):
//
//   mos-bindertest serve NAME    register service NAME and serve it
//   mos-bindertest client NAME   call it; prints [PASS]/[FAIL] lines, exits 1 on failure
//   mos-bindertest creds         the guest's credentials (get/set*id); same output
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
#include <android/binder_ibinder.h>
#include <android/binder_parcel.h>
#include <android/binder_status.h>
#include <dlfcn.h>
#include <errno.h>
#include <grp.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <time.h>
#include <unistd.h>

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

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "creds")) return creds();
  if (argc != 3 || (strcmp(argv[1], "serve") && strcmp(argv[1], "client"))) {
    fprintf(stderr, "usage: %s serve|client NAME | creds\n", argv[0]);
    return 2;
  }
  load_platform_api();
  test_class = AIBinder_Class_define("mos.ITest", on_create, on_destroy, srv_transact);
  cb_class = AIBinder_Class_define("mos.ICallback", on_create, on_destroy, cb_transact);
  return !strcmp(argv[1], "serve") ? serve(argv[2]) : client(argv[2]);
}
