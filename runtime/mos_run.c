// mos-run: start a guest program from a guest root, without execve.
//
//   mos-run -r GUEST_ROOT [-b [-g RENDERER]|-a] [-C DIR] [-e NAME=VALUE]... [-0 ARGV0] [-v] PROGRAM [ARG]...
//
// PROGRAM is a guest path (e.g. /system/bin/toybox). It is mapped by our own
// ELF loader together with its interpreter (the guest's /system/bin/linker64),
// which then loads the guest's libraries through the interceptor, so the whole
// process sees the guest tree as "/". /proc and /sys stay the host's; /dev is
// the guest's except the host device nodes that work the same in a VM
// (intercept.c). With -b, PROGRAM is the VM's init (/system/bin/init
// second_stage): the VM boots, with an empty /dev and process table; -g
// gives it a GPU, the renderer program (render/mos_render.cpp) the pipe
// server hands the guest's graphics connections to.
//
// With -a, PROGRAM joins the VM running in GUEST_ROOT (its binder, as
// `adb shell` would). mos-run stays behind as the keeper of the guest
// processes it starts (keep()).
#define _GNU_SOURCE
#include "rt.h"
#include "render_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <signal.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static void usage(void) {
  fprintf(stderr,
          "usage: mos-run -r GUEST_ROOT [-s SYSTEM_TREE] [-b [-g RENDERER]|-a] [-C DIR] [-e NAME=VALUE]... [-0 ARGV0] [-v] PROGRAM [ARG]...\n"
          "       mos-run -I GUEST_ROOT LINE...   (the VM's touchscreen: d ID X Y, m ID X Y, u ID, c; w MS waits)\n"
          "       mos-run -N   (may this process make a user namespace, and a pid namespace in it?)\n"
          "  -r ROOT   guest root directory (default: $MOS_GUEST_ROOT)\n"
          "  -s TREE   take the read-only partitions (/system, /vendor, /apex, ...) from\n"
          "            TREE, shared by several VMs, and the rest from ROOT (docs/M5.md)\n"
          "  -b        boot: PROGRAM is the VM's init (fresh /dev and process table)\n"
          "  -g PROG   with -b: the VM's renderer (a host program: mos-render)\n"
          "  -a        attach: run PROGRAM in the VM running in ROOT (booted with -b)\n"
          "  -C DIR    guest working directory (default: /)\n"
          "  -e N=V    set a guest environment variable (repeatable)\n"
          "  -0 ARGV0  argv[0] for the program (default: PROGRAM)\n"
          "  -v        say what is being loaded\n");
  exit(2);
}

static void die(const char *fmt, const char *a, const char *b) {
  fprintf(stderr, "mos-run: ");
  fprintf(stderr, fmt, a, b);
  fputc('\n', stderr);
  exit(127);
}

static char root[RT_ROOT_MAX], sys[RT_ROOT_MAX];
static size_t root_len, sys_len;

static void host_path(char *out, size_t cap, const char *guest) {
  const char *top = sys_len && rt_is_sys_path(guest) ? sys : root;
  if ((size_t)snprintf(out, cap, "%s%s", top, guest) >= cap) die("path too long: %s%s", guest, "");
}

// A host directory, resolved, for -r and -s.
static size_t tree_arg(const char *what, const char *arg, char *out) {
  char buf[PATH_MAX];
  if (!realpath(arg, buf)) die("%s: %s", arg, strerror(errno));
  if (strlen(buf) + 2 >= RT_ROOT_MAX) die("%s path too long: %s", what, buf);
  strcpy(out, buf);
  return strlen(out);
}

// ---- guest environment ------------------------------------------------------
static char *env[256];
static int nenv;

static void env_set(const char *kv) {
  size_t k = strcspn(kv, "=");
  for (int i = 0; i < nenv; i++)
    if (!strncmp(env[i], kv, k) && env[i][k] == '=') {
      env[i] = strdup(kv);
      return;
    }
  if (nenv < 255) env[nenv++] = strdup(kv);
}

// The environment Android's init gives every process comes from the
// `export NAME VALUE` lines of /init.environ.rc in the guest's root.
static void env_from_init_rc(void) {
  char p[PATH_MAX], line[4096];
  host_path(p, sizeof p, "/init.environ.rc");
  FILE *f = fopen(p, "r");
  if (!f) {
    env_set("PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:"
            "/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin");
    env_set("ANDROID_ROOT=/system");
    env_set("ANDROID_DATA=/data");
    return;
  }
  while (fgets(line, sizeof line, f)) {
    char name[256], value[3800];
    if (sscanf(line, " export %255s %3799s", name, value) == 2) {
      char kv[4096];
      snprintf(kv, sizeof kv, "%s=%s", name, value);
      env_set(kv);
    }
  }
  fclose(f);
}

static const char *env_get(const char *name) {
  size_t k = strlen(name);
  for (int i = 0; i < nenv; i++)
    if (!strncmp(env[i], name, k) && env[i][k] == '=') return env[i] + k + 1;
  return NULL;
}

// ---- binder -------------------------------------------------------------------
// The guest's end of the control socket to the VM's binder broker, at the
// top of the runtime's fd range, inherited by every guest process (not
// close-on-exec). The range sits below the soft RLIMIT_NOFILE, raised to 2048
// if it is lower (and the hard limit allows). The broker is a new one, which
// in a boot also lets processes join the VM (listening in .mos/), or, to join
// (attach), the running VM's.
enum { VM_OWN, VM_BOOT, VM_ATTACH };

static int join_vm(void) {
  char dir[PATH_MAX];
  snprintf(dir, sizeof dir, "%s/.mos", root);
  int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  int dfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (s < 0 || dfd < 0) return -errno;
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "/proc/self/fd/%d/binder", dfd);
  int r = connect(s, (struct sockaddr *)&a, sizeof a) ? -errno : s;
  close(dfd);
  if (r < 0) close(s);
  return r;
}

static void setup_binder(int verbose, int mode) {
  struct rlimit rl;
  if (getrlimit(RLIMIT_NOFILE, &rl)) return;
  if (rl.rlim_cur < 2048 && rl.rlim_max > rl.rlim_cur) {
    rl.rlim_cur = rl.rlim_max < 2048 ? rl.rlim_max : 2048;
    setrlimit(RLIMIT_NOFILE, &rl);
    getrlimit(RLIMIT_NOFILE, &rl);
  }
  if (rl.rlim_cur < 2 * RT_FD_SPAN) {
    fprintf(stderr, "mos-run: no binder: RLIMIT_NOFILE is %lu\n", (unsigned long)rl.rlim_cur);
    return;
  }
  rt_fd_base = rl.rlim_cur >= 2048 ? 1536 : (int)rl.rlim_cur - RT_FD_SPAN;
  char dir[PATH_MAX];
  snprintf(dir, sizeof dir, "%s/.mos", root);
  int ctl = mode == VM_ATTACH ? join_vm() : rt_binderd_start(mode == VM_BOOT ? dir : NULL);
  if (ctl < 0 && mode == VM_ATTACH) die("no VM is running in %s: %s", root, strerror(-ctl));
  int want = rt_fd_base + RT_FD_SPAN - 1;
  if (ctl < 0 || dup2(ctl, want) != want) {
    fprintf(stderr, "mos-run: no binder: cannot start the broker: %s\n", strerror(ctl < 0 ? -ctl : errno));
    return;
  }
  close(ctl);
  rt_binder_ctl = want;
  int rfd = open(*root ? root : "/", O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (rfd >= 0 && dup2(rfd, want - 1) == want - 1) rt_root_fd = want - 1;
  if (rfd >= 0) close(rfd);
  if (verbose) fprintf(stderr, "mos-run: binder broker started, fds %d-%d\n", rt_fd_base, want);
}

// ---- the goldfish pipe ------------------------------------------------------------
// A boot starts the VM's pipe server (pipesrv.c: the emulator's host half the
// guest's emulator HALs talk to). mos-run, the keeper, holds its life line;
// guest processes don't.
static int pipe_life = -1;

static void setup_pipe(int verbose) {
  char dir[PATH_MAX];
  snprintf(dir, sizeof dir, "%s/.mos", root);
  pipe_life = rt_pipesrv_start(dir);
  if (pipe_life < 0) fprintf(stderr, "mos-run: no goldfish pipe: %s\n", strerror(-pipe_life));
  else if (verbose) fprintf(stderr, "mos-run: pipe server listening in %s\n", dir);
}

// A boot starts the VM's input server too (inputsrv.c: its touchscreen at
// /dev/input/event0), the same way.
static int input_life = -1;

static void setup_input(int verbose) {
  input_life = rt_inputsrv_start(root);
  if (input_life < 0) fprintf(stderr, "mos-run: no input devices: %s\n", strerror(-input_life));
  else if (verbose) fprintf(stderr, "mos-run: input server serving %s/dev/input\n", root);
}

// A boot with -g also starts the VM's renderer (render/mos_render.cpp), a
// host program: it gets a socket listening on .mos/render (bound here, so
// it is there before the guest's first graphics connection), a life line
// like the pipe server's, and the .mos directory. Detached the same way.
static int render_life = -1;

static void setup_render(const char *prog, int verbose) {
  char dir[PATH_MAX], lfd_s[16], life_s[16];
  snprintf(dir, sizeof dir, "%s/.mos", root);
  int dfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC), sv[2] = {-1, -1};
  int s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  struct sockaddr_un a = {.sun_family = AF_UNIX};
  snprintf(a.sun_path, sizeof a.sun_path, "/proc/self/fd/%d/%s", dfd, RENDER_SOCK);
  if (dfd < 0 || s < 0 || (unlinkat(dfd, RENDER_SOCK, 0) && errno != ENOENT) ||
      bind(s, (struct sockaddr *)&a, sizeof a) || listen(s, 64) ||
      socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv)) {
    fprintf(stderr, "mos-run: no renderer: %s\n", strerror(errno));
    if (s >= 0) close(s);
    if (dfd >= 0) close(dfd);
    return;
  }
  close(dfd);
  fflush(NULL);
  pid_t pid = fork();
  if (pid == 0) {
    if (fork() != 0) _exit(0);
    setsid();
    // Its two ends survive the exec; nothing else of the keeper's does.
    fcntl(s, F_SETFD, 0);
    fcntl(sv[0], F_SETFD, 0);
    snprintf(lfd_s, sizeof lfd_s, "%d", s);
    snprintf(life_s, sizeof life_s, "%d", sv[0]);
    execl(prog, prog, lfd_s, life_s, dir, (char *)NULL);
    fprintf(stderr, "mos-run: renderer %s: %s\n", prog, strerror(errno));
    _exit(127);
  }
  close(s);
  close(sv[0]);
  int st;
  while (pid > 0 && waitpid(pid, &st, 0) < 0 && errno == EINTR) {
  }
  if (pid < 0) {
    close(sv[1]);
    fprintf(stderr, "mos-run: no renderer: %s\n", strerror(errno));
    return;
  }
  render_life = sv[1];
  if (verbose) fprintf(stderr, "mos-run: renderer %s listening in %s\n", prog, dir);
}

// ---- the VM's processes ---------------------------------------------------------
// The guest's first process is a child of mos-run, which stays behind as the
// keeper of the VM's processes: a subreaper, so the guest processes their
// parents leave behind become its children instead of escaping to the
// host's init, and once the first process exits, or mos-run is told to stop
// (SIGTERM, SIGINT, SIGHUP, SIGQUIT), every guest process left is killed: the
// VM powers off. mos-run then exits as the first process did. In a boot (-b)
// the first process, init, is a subreaper too, so it reaps the orphans of
// its services as init does on a device.
static volatile sig_atomic_t stop_sig;
static void on_stop(int sig) { stop_sig = sig; }
static const int stop_sigs[] = {SIGTERM, SIGINT, SIGHUP, SIGQUIT};

// Kill and reap every child, and the orphans that become children as their
// parents die, until none is left (or ~10 s).
static void kill_children(void) {
  pid_t self = getpid();
  for (int round = 0; round < 1000; round++) {
    int found = 0;
    DIR *d = opendir("/proc");
    struct dirent *e;
    while (d && (e = readdir(d))) {
      char path[300], buf[512];
      if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
      snprintf(path, sizeof path, "/proc/%s/stat", e->d_name);
      int fd = open(path, O_RDONLY | O_CLOEXEC);
      if (fd < 0) continue;
      ssize_t n = read(fd, buf, sizeof buf - 1);
      close(fd);
      if (n <= 0) continue;
      buf[n] = 0;
      char *c = strrchr(buf, ')');
      int ppid;
      if (c && sscanf(c + 1, " %*c %d", &ppid) == 1 && ppid == self) {
        kill(atoi(e->d_name), SIGKILL);
        found = 1;
      }
    }
    if (d) closedir(d);
    pid_t p;
    while ((p = waitpid(-1, NULL, WNOHANG)) > 0) {
    }
    if (!found && p < 0 && errno == ECHILD) return;
    usleep(10000);
  }
}

static void keep(pid_t top) {
  int st = 0;
  for (;;) {
    int s;
    pid_t p = waitpid(-1, &s, 0);
    if (p == top) {
      st = s;
      break;
    }
    if (p < 0 && errno == EINTR) {
      if (stop_sig) break;
      continue;
    }
    if (p < 0) break;
  }
  kill_children();
  int sig = stop_sig ? stop_sig : WIFSIGNALED(st) ? WTERMSIG(st) : 0;
  if (sig) {
    signal(sig, SIG_DFL);
    raise(sig);
    _exit(128 + sig);
  }
  _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 1);
}

// Fork the guest's first process; the caller (mos-run) becomes its keeper and
// never returns from here.
static void start_vm(int boot) {
  prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
  struct sigaction sa;
  memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_stop;
  for (size_t k = 0; k < sizeof stop_sigs / sizeof *stop_sigs; k++) sigaction(stop_sigs[k], &sa, NULL);
  fflush(NULL);
  pid_t keeper = getpid(), top = fork();
  if (top < 0) die("fork: %s%s", strerror(errno), "");
  if (top > 0) {
    if (rt_binder_ctl >= 0) close(rt_binder_ctl);  // the broker goes when the guest does
    keep(top);
  }
  for (size_t k = 0; k < sizeof stop_sigs / sizeof *stop_sigs; k++) signal(stop_sigs[k], SIG_DFL);
  if (pipe_life >= 0) close(pipe_life);
  if (render_life >= 0) close(render_life);
  if (input_life >= 0) close(input_life);
  prctl(PR_SET_CHILD_SUBREAPER, boot, 0, 0, 0);
  prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);  // the keeper killed: the VM goes too
  if (getppid() != keeper) _exit(127);
}

// ---- program lookup -----------------------------------------------------------
static int guest_is_exec(const char *guest) {
  char p[PATH_MAX];
  host_path(p, sizeof p, guest);
  struct stat st;
  return stat(p, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111);
}

static void resolve_program(const char *prog, const char *cwd, char *out, size_t cap) {
  if (prog[0] == '/') {
    snprintf(out, cap, "%s", prog);
    return;
  }
  if (strchr(prog, '/')) {
    snprintf(out, cap, "%s%s%s", cwd, strcmp(cwd, "/") ? "/" : "", prog);
    return;
  }
  const char *path = env_get("PATH");
  while (path && *path) {
    size_t n = strcspn(path, ":");
    snprintf(out, cap, "%.*s/%s", (int)n, path, prog);
    if (guest_is_exec(out)) return;
    path += n + (path[n] == ':');
  }
  die("%s: not found in the guest's PATH%s", prog, "");
}

// What the host lets this process do about a pid namespace of the VM's own,
// in which init would really be pid 1 (docs/M4.md, "init as the VM's pid
// 1"): it needs CAP_SYS_ADMIN, which an app could only have in a user
// namespace of its own. Prints one line; changes nothing here (a child tries).
static int probe_ns(void) {
  fflush(NULL);
  pid_t c = fork();
  if (c == 0) {
    char out[256];
    int n;
    if (unshare(CLONE_NEWUSER)) {
      n = snprintf(out, sizeof out, "user namespace: %s\n", strerror(errno));
    } else if (unshare(CLONE_NEWPID)) {
      n = snprintf(out, sizeof out, "user namespace: ok; a pid namespace in it: %s\n", strerror(errno));
    } else {
      pid_t g = fork();
      if (g == 0) _exit(getpid() == 1 ? 0 : 1);
      int st = 0;
      if (g > 0) waitpid(g, &st, 0);
      n = snprintf(out, sizeof out, "user namespace: ok; a pid namespace in it: %s\n",
                   g < 0 ? strerror(errno) : WIFEXITED(st) && WEXITSTATUS(st) == 0 ? "ok, its first process is pid 1" : "made, but its first process isn't pid 1");
    }
    if (write(1, out, (size_t)n) < 0) _exit(1);
    _exit(0);
  }
  int st = 0;
  if (c < 0 || waitpid(c, &st, 0) != c) return 1;
  if (WIFSIGNALED(st))
    printf("refused: the child was killed by signal %d%s\n", WTERMSIG(st),
           WTERMSIG(st) == SIGSYS ? " (SIGSYS: the app's seccomp filter)" : "");
  return 0;
}

int main(int argc, char **argv) {
  const char *root_arg = getenv("MOS_GUEST_ROOT"), *cwd = "/", *argv0 = NULL, *renderer = NULL, *sys_arg = NULL;
  int verbose = 0, boot = 0, attach = 0, i = 1;
  char *extra_env[64];
  int nextra = 0;
  if (argc >= 3 && !strcmp(argv[1], "-I")) return rt_input_client(argv[2], argc - 3, argv + 3);
  if (argc == 2 && !strcmp(argv[1], "-N")) return probe_ns();
  for (; i < argc && argv[i][0] == '-'; i++) {
    const char *o = argv[i];
    if (!strcmp(o, "--")) { i++; break; }
    if (!strcmp(o, "-v")) { verbose = 1; continue; }
    if (!strcmp(o, "-b")) { boot = 1; continue; }
    if (!strcmp(o, "-a")) { attach = 1; continue; }
    if (i + 1 >= argc) usage();
    if (!strcmp(o, "-r")) root_arg = argv[++i];
    else if (!strcmp(o, "-s")) sys_arg = argv[++i];
    else if (!strcmp(o, "-C")) cwd = argv[++i];
    else if (!strcmp(o, "-0")) argv0 = argv[++i];
    else if (!strcmp(o, "-g")) renderer = argv[++i];
    else if (!strcmp(o, "-e") && nextra < 64) extra_env[nextra++] = argv[++i];
    else usage();
  }
  if (i >= argc || !root_arg || (boot && attach) || (renderer && !boot)) usage();
  if (cwd[0] != '/') die("-C wants an absolute guest path, not %s%s", cwd, "");

  root_len = tree_arg("guest root", root_arg, root);
  if (root_len == 1) root_len = 0, root[0] = 0;  // guest root "/" = the host's
  if (sys_arg) {
    sys_len = tree_arg("system tree", sys_arg, sys);
    if (sys_len == 1 || !root_len) die("-s wants a guest root and a system tree of their own (%s, %s)", root, sys);
  }

  env_from_init_rc();
  env_set("HOME=/");
  env_set("TMPDIR=/data/local/tmp");
  const char *term = getenv("TERM");
  if (term) {
    char kv[256];
    snprintf(kv, sizeof kv, "TERM=%s", term);
    env_set(kv);
  }
  for (int k = 0; k < nextra; k++) {
    if (!strchr(extra_env[k], '=')) die("-e wants NAME=VALUE, not %s%s", extra_env[k], "");
    env_set(extra_env[k]);
  }
  env[nenv] = NULL;

  // Program, and #! scripts (one level, as the kernel does).
  char prog[PATH_MAX];
  resolve_program(argv[i], cwd, prog, sizeof prog);
  char *gargv[512];
  int gargc = 0;
  char script_interp[256], script_arg[256];
  {
    char hp[PATH_MAX], head[256];
    host_path(hp, sizeof hp, prog);
    int fd = open(hp, O_RDONLY | O_CLOEXEC);
    if (fd < 0) die("%s: %s", prog, strerror(errno));
    ssize_t n = read(fd, head, sizeof head - 1);
    close(fd);
    head[n > 0 ? n : 0] = 0;
    if (n > 2 && head[0] == '#' && head[1] == '!') {
      char *nl = strchr(head, '\n');
      if (!nl) die("%s: #! line too long%s", prog, "");
      *nl = 0;
      script_arg[0] = 0;
      if (sscanf(head + 2, " %255s %255[^\n]", script_interp, script_arg) < 1) die("%s: empty #! line%s", prog, "");
      gargv[gargc++] = script_interp;
      if (script_arg[0]) gargv[gargc++] = script_arg;
      gargv[gargc++] = prog;
      i++;  // the script's own argv[0] is replaced by its path
    } else {
      gargv[gargc++] = (char *)(argv0 ? argv0 : argv[i]);
      i++;
    }
  }
  for (; i < argc && gargc < 510; i++) gargv[gargc++] = argv[i];
  gargv[gargc] = NULL;
  const char *exe = gargv[0] == script_interp ? script_interp : prog;

  // What /proc/self/exe should say: the fully resolved guest path.
  struct rt_guest g;
  memset(&g, 0, sizeof g);
  memcpy(g.root, root, root_len + 1);
  g.root_len = root_len;
  memcpy(g.sys, sys, sys_len + 1);
  g.sys_len = sys_len;
  char hp[PATH_MAX], real[PATH_MAX];
  host_path(hp, sizeof hp, exe);
  if (!realpath(hp, real)) die("%s: %s", exe, strerror(errno));
  int in_sys = sys_len && !strncmp(real, sys, sys_len) && real[sys_len] == '/';
  size_t top = in_sys ? sys_len : root_len;
  if (!in_sys && (strncmp(real, root, root_len) || real[root_len] != '/'))
    die("%s resolves outside the guest root (%s)", exe, real);
  snprintf(g.exe_host, sizeof g.exe_host, "%s", real);
  snprintf(g.exe_guest, sizeof g.exe_guest, "%s", real + top);

  // The VM's shared state (file owners, credentials by pid): mapped before
  // rt_exec_init, so guest execs keep it.
  int vm = rt_vm_setup(root);
  if (vm) fprintf(stderr, "mos-run: no VM state in %s/.mos: %s\n", root, strerror(-vm));
  if (boot && !vm) rt_vm_boot(root);
  setup_binder(verbose, boot ? VM_BOOT : attach ? VM_ATTACH : VM_OWN);
  if (boot && !vm && renderer) setup_render(renderer, verbose);
  if (boot && !vm) setup_pipe(verbose);
  if (boot && !vm) setup_input(verbose);
  start_vm(boot);
  // This process becomes the guest's first program: in a boot, init, the
  // VM's pid 1 (intercept.c). A VM of its own has none; a process that joins
  // one leaves the record alone.
  if (!vm && !attach) rt_vm_set_init(boot ? getpid() : 0);

  // Before anything of the guest's is mapped: what the runtime keeps across
  // guest execs, and the host's auxv the guest's is built from.
  if (rt_save_auxv() || rt_exec_init()) die("cannot read /proc/self: %s%s", strerror(errno), "");

  char err[512];
  struct rt_image image, interp;
  long rc = rt_load_elf(g.exe_host, &image, err, sizeof err);
  if (rc) die("%s (%s)", err, strerror((int)-rc));
  if (verbose) fprintf(stderr, "mos-run: %s at %#lx\n", g.exe_guest, (unsigned long)image.base);
  int dynamic = image.interp[0] != 0;
  if (dynamic) {
    char ip[PATH_MAX];
    host_path(ip, sizeof ip, image.interp);
    rc = rt_load_elf(ip, &interp, err, sizeof err);
    if (rc) die("interpreter %s (%s)", err, strerror((int)-rc));
    if (verbose) fprintf(stderr, "mos-run: interpreter %s at %#lx\n", image.interp, (unsigned long)interp.base);
  }
  void *sp = rt_build_stack(&image, dynamic ? &interp : NULL, gargv, env, prog, err, sizeof err);
  if (!sp) die("%s%s", err, "");

  char hcwd[PATH_MAX];
  host_path(hcwd, sizeof hcwd, cwd);
  if (chdir(hcwd)) die("guest directory %s: %s", cwd, strerror(errno));
  // The process's name, as the kernel's exec sets it: the program's file name
  // (the guest's, as exec.c does for later execs), not the runtime's.
  const char *base = strrchr(prog, '/');
  prctl(PR_SET_NAME, base ? base + 1 : prog, 0, 0, 0);
  fflush(NULL);
  if (rt_intercept_install(&g)) die("cannot install the interceptor: %s%s", strerror(errno), "");
  rt_enter(sp, dynamic ? interp.entry : image.entry);
}
