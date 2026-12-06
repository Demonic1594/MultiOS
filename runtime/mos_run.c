// mos-run: start a guest program from a guest root, without execve.
//
//   mos-run -r GUEST_ROOT [-C DIR] [-e NAME=VALUE]... [-0 ARGV0] [-v] PROGRAM [ARG]...
//
// PROGRAM is a guest path (e.g. /system/bin/toybox). It is mapped by our own
// ELF loader together with its interpreter (the guest's /system/bin/linker64),
// which then loads the guest's libraries through the interceptor, so the whole
// process sees the guest tree as "/". /proc, /sys and /dev stay the host's.
#define _GNU_SOURCE
#include "rt.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static void usage(void) {
  fprintf(stderr,
          "usage: mos-run -r GUEST_ROOT [-C DIR] [-e NAME=VALUE]... [-0 ARGV0] [-v] PROGRAM [ARG]...\n"
          "  -r ROOT   guest root directory (default: $MOS_GUEST_ROOT)\n"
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

static char root[RT_ROOT_MAX];
static size_t root_len;

static void host_path(char *out, size_t cap, const char *guest) {
  if ((size_t)snprintf(out, cap, "%s%s", root, guest) >= cap) die("path too long: %s%s", guest, "");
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
// Start the VM's binder broker and give the guest its end of the control
// socket, at the top of the runtime's fd range, inherited by every guest
// process (not close-on-exec). The range sits below the soft RLIMIT_NOFILE,
// raised to 2048 if it is lower (and the hard limit allows).
static void setup_binder(int verbose) {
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
  int ctl = rt_binderd_start();
  int want = rt_fd_base + RT_FD_SPAN - 1;
  if (ctl < 0 || dup2(ctl, want) != want) {
    fprintf(stderr, "mos-run: no binder: cannot start the broker: %s\n", strerror(ctl < 0 ? -ctl : errno));
    return;
  }
  close(ctl);
  rt_binder_ctl = want;
  if (verbose) fprintf(stderr, "mos-run: binder broker started, fds %d-%d\n", rt_fd_base, want);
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

int main(int argc, char **argv) {
  const char *root_arg = getenv("MOS_GUEST_ROOT"), *cwd = "/", *argv0 = NULL;
  int verbose = 0, i = 1;
  char *extra_env[64];
  int nextra = 0;
  for (; i < argc && argv[i][0] == '-'; i++) {
    const char *o = argv[i];
    if (!strcmp(o, "--")) { i++; break; }
    if (!strcmp(o, "-v")) { verbose = 1; continue; }
    if (i + 1 >= argc) usage();
    if (!strcmp(o, "-r")) root_arg = argv[++i];
    else if (!strcmp(o, "-C")) cwd = argv[++i];
    else if (!strcmp(o, "-0")) argv0 = argv[++i];
    else if (!strcmp(o, "-e") && nextra < 64) extra_env[nextra++] = argv[++i];
    else usage();
  }
  if (i >= argc || !root_arg) usage();
  if (cwd[0] != '/') die("-C wants an absolute guest path, not %s%s", cwd, "");

  char rootbuf[PATH_MAX];
  if (!realpath(root_arg, rootbuf)) die("guest root %s: %s", root_arg, strerror(errno));
  if (strlen(rootbuf) + 2 >= RT_ROOT_MAX) die("guest root path too long: %s%s", rootbuf, "");
  strcpy(root, rootbuf);
  root_len = strlen(root);
  if (root_len == 1) root_len = 0, root[0] = 0;  // guest root "/" = the host's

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
  char hp[PATH_MAX], real[PATH_MAX];
  host_path(hp, sizeof hp, exe);
  if (!realpath(hp, real)) die("%s: %s", exe, strerror(errno));
  if (strncmp(real, root, root_len) || (real[root_len] != '/'))
    die("%s resolves outside the guest root (%s)", exe, real);
  snprintf(g.exe_host, sizeof g.exe_host, "%s", real);
  snprintf(g.exe_guest, sizeof g.exe_guest, "%s", real + root_len);

  setup_binder(verbose);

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
  fflush(NULL);
  if (rt_intercept_install(&g)) die("cannot install the interceptor: %s%s", strerror(errno), "");
  rt_enter(sp, dynamic ? interp.entry : image.entry);
}
