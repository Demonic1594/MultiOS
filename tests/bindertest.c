// mos-bindertest: binder calls between guest processes, through the guest's
// own libbinder (libbinder_ndk) and servicemanager. Run inside the guest
// (tests/m2.sh):
//
//   mos-bindertest serve NAME    register service NAME and serve it
//   mos-bindertest client NAME   call it; prints [PASS]/[FAIL] lines, exits 1 on failure
//
// The client checks: lookup through servicemanager, ping, a call with the
// caller's pid/uid as the driver reports them, a file descriptor passed in a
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
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
  int32_t pid = -1, uid = -1;
  st = AIBinder_prepareTransaction(srv, &in);
  if (st == STATUS_OK) st = AParcel_writeString(in, "hello", 5);
  if (st == STATUS_OK) st = AIBinder_transact(srv, ECHO, &in, &out, 0);
  if (st == STATUS_OK) st = AParcel_readString(out, &s, str_alloc);
  if (st == STATUS_OK) st = AParcel_readInt32(out, &pid);
  if (st == STATUS_OK) st = AParcel_readInt32(out, &uid);
  if (out) AParcel_delete(out);
  snprintf(d, sizeof d, "status %d, reply \"%s\"", st, s ? s : "");
  result(st == STATUS_OK && s && !strcmp(s, "echo:hello"), "call with a string, reply", d);
  free(s);
  snprintf(d, sizeof d, "pid %d (ours %d), uid %d", pid, getpid(), uid);
  result(pid == getpid() && uid == 0, "caller's pid and uid as the server sees them", d);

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

int main(int argc, char **argv) {
  if (argc != 3 || (strcmp(argv[1], "serve") && strcmp(argv[1], "client"))) {
    fprintf(stderr, "usage: %s serve|client NAME\n", argv[0]);
    return 2;
  }
  load_platform_api();
  test_class = AIBinder_Class_define("mos.ITest", on_create, on_destroy, srv_transact);
  cb_class = AIBinder_Class_define("mos.ICallback", on_create, on_destroy, cb_transact);
  return !strcmp(argv[1], "serve") ? serve(argv[2]) : client(argv[2]);
}
