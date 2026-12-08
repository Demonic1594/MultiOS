// MultiOS guest runtime: shared declarations.
//
// The runtime has two halves:
//  - loader.c / mos_run.c run in the host world, before the guest starts, and
//    may use the host libc freely.
//  - intercept.c keeps running after control passes to the guest. By then the
//    guest's own libc owns the thread pointer (TPIDR_EL0 / FS), so that code
//    must not touch TLS: no errno, no stdio, no stack protector. It calls the
//    kernel only through rt_syscall(), whose single syscall instruction is the
//    one place our seccomp filter lets through untrapped.
#pragma once
#include <stddef.h>
#include <stdint.h>

#define RT_PATH_MAX 4096
#define RT_ROOT_MAX 1024

// Issue a syscall from the trusted stub (never trapped by our filter).
long rt_syscall(long nr, long a, long b, long c, long d, long e, long f);
extern char rt_stub_start[], rt_stub_end[];

// Switch to the new stack and jump to the guest's entry point, with every
// other register zeroed, the way the kernel starts a fresh program.
__attribute__((noreturn)) void rt_enter(void *sp, uintptr_t entry);

// Call fn(arg) on another stack; fn must not return.
__attribute__((noreturn)) void rt_call_on_stack(void (*fn)(void *), void *arg, void *stack_top);

// ---- interceptor (intercept.c) ----------------------------------------------
struct rt_guest {
  char root[RT_ROOT_MAX];        // host path of the guest's "/", no trailing slash
  size_t root_len;
  char sys[RT_ROOT_MAX];         // the shared tree of read-only partitions (mos-run -s), or ""
  size_t sys_len;
  char exe_guest[RT_PATH_MAX];   // what /proc/self/exe reads as inside the guest
  char exe_host[RT_PATH_MAX];    // the host file behind it (for stat/open)
};

// Install the SIGSYS handler and the seccomp filter. Afterwards every
// path-taking syscall, from any code in the process, sees the guest's view.
int rt_intercept_install(const struct rt_guest *g);

// Translate a guest path to the host path the kernel should see. Returns p
// itself if it needs no change, buf if it was rewritten, or NULL if the result
// would not fit.
const char *rt_map_path(const char *p, char *buf, size_t cap);

// Counters, for tests and diagnostics.
extern volatile long rt_n_trapped, rt_n_foreign;

// The guest program /proc/self/exe stands for (changes on exec).
void rt_set_exe(const char *guest, const char *host);
// Host path -> guest path, in place; returns the new length.
long rt_unmap_path(char *s, long len);
// Whether a guest path is in one of the read-only partitions a shared tree
// holds (/system, /vendor, /apex, ...).
int rt_is_sys_path(const char *guest);
// Forget the guest's SIGSYS handler (exec resets handlers), keeping SIG_IGN.
void rt_reset_guest_sigsys(void);

// ---- credentials (cred.c) ---------------------------------------------------------
// The guest's uids, gids and capabilities: get*id, set*id, getgroups and
// setgroups, capget and capset, the capability prctls (rt_cred_call takes the
// call's number and arguments), and what other parts check.
long rt_cred_call(long nr, const long a[6]);
int rt_cred_euid(void);
int rt_cred_fsuid(void);
int rt_cred_fsgid(void);
int rt_cred_in_group(unsigned gid);
int rt_cred_capable(int cap);  // in the effective set
void rt_cred_exec(void);       // exec: the capabilities a new program gets
void rt_cred_status(int u[4], int g[4], const unsigned **grp, int *ngrp, uint64_t cap[5]);

// ---- VM state and file ownership (owner.c) ------------------------------------------
// State every process of a VM shares, mapped from the guest tree before the
// guest starts (host code; returns 0 or -errno): the guest's file owners and
// each process's credentials. rt_host_uid is the app's (real) uid.
int rt_vm_setup(const char *root);
int rt_vm_boot(const char *root);  // a boot: fresh /dev, kernel log, process table
extern unsigned rt_host_uid;
// The owner a stat result shows (struct stat / struct statx, in place).
void rt_own_fix_stat(void *st);
void rt_own_fix_statx(void *stx);
// chown of (dirfd, host path) or of dirfd itself (path NULL), AT_* flags.
long rt_own_chown(long dirfd, const char *path, long uid, long gid, long flags);
// Creating files: whether to record the creator, and recording it.
int rt_own_will_create(long dirfd, const char *path);
void rt_own_created(long dirfd, const char *path);
// Removing a name: the entry to drop if it was the file's last.
int rt_own_unlinking(long dirfd, const char *path, uint64_t key[2]);
void rt_own_unlinked(const uint64_t key[2]);
// The guest euid/egid of each process, for SO_PEERCRED and the like.
void rt_vm_publish_cred(long pid, unsigned uid, unsigned gid);
void rt_vm_peer_cred(long pid, unsigned *uid, unsigned *gid);
// The VM's pid 1: init's real pid, set as the VM boots (host code; 0: no
// init), and read by the handler, which shows it to the guest as 1.
void rt_vm_set_init(long pid);
long rt_vm_init_pid(void);
// The VM's bind mounts (clean guest paths): add or replace the one on target
// (0 or -errno), remove it (0, or -EINVAL if there is none), and look up the
// deepest one a path is in: its source in src, and how much of p it covers
// (0: none).
#define RT_BIND_PATH 128  // the longest path (with its NUL) a bind mount can name
long rt_vm_bind(const char *source, const char *target);
long rt_vm_unbind(const char *target);
size_t rt_vm_bound(const char *p, char *src, size_t cap);
// A pid the guest names, as the host's (1: init), and a host pid as the
// guest sees it (intercept.c).
long rt_host_pid(long pid);
long rt_guest_pid(long pid);
// From /proc/<pid>/stat: state, parent, start time (clock ticks since boot);
// any may be NULL. 0 or -1 (owner.c).
int rt_proc_stat(long pid, char *state, long *ppid, uint64_t *start);

// ---- binder (binder.c: guest side; binderd.c: the broker) ---------------------
// Runtime-private fds (binder connections, buffers, the control socket) live
// in [rt_fd_base, rt_fd_base + RT_FD_SPAN), where the filter traps ioctl,
// mmap, close, close_range, dup2 and dup3. A guest binder fd is one of them.
#define RT_FD_SPAN 256
extern int rt_fd_base;
extern int rt_binder_ctl;   // control socket to the broker; -1: no binder
// The guest root as a directory fd (O_PATH), at the same number in every
// process of the VM (just below the control socket): unix socket paths are
// named through it (/proc/self/fd/N/dev/socket/...). -1: none.
extern int rt_root_fd;

// Start the broker (host code; before the guest starts), listening for
// processes that join the VM in listen_dir/binder unless it is NULL. Returns
// the control socket or -errno.
int rt_binderd_start(const char *listen_dir);
long rt_binder_open(int ctx, long flags);  // ctx: MB_CTX_*
long rt_binder_ioctl(long fd, unsigned long cmd, long arg);
long rt_binder_mmap(const long a[6]);
long rt_binder_close(long fd);
long rt_binder_close_range(unsigned long first, unsigned long last, long flags);

// ---- the goldfish pipe (intercept.c: guest side; pipesrv.c: the server) -------
// The socket the VM's pipe server listens on, in the tree's .mos/ (named
// through the root fd by guest processes). The server starts with a boot.
#define RT_PIPE_SOCK "pipe"
int rt_pipesrv_start(const char *dir);
// The VM's modem (docs/M5.md, step 2b): the port the image's RIL opens (the
// pipe server names it in the boot property vendor.qemu.vport.modem, as the
// emulator names its virtio console port), and the pipe service an open of
// it connects to. The server offers it when the VM has an IMEI (RT_MODEM_FILE
// in .mos/, imei=...).
#define RT_MODEM_DEV "/dev/vport0p1"
#define RT_MODEM_SERVICE "modem"
#define RT_MODEM_FILE "modem"

// ---- the goldfish address space device (asdev.c) ------------------------------
// Each open is a memfd; the filter traps ioctl with these commands on any fd.
#define RT_AS_NCMDS 5
extern const unsigned int rt_as_cmds[RT_AS_NCMDS];
long rt_as_open(long flags);
void rt_let_renderer_read(void);  // the renderer may read this process's memory (Yama)
long rt_as_ioctl(long fd, unsigned long cmd, long arg);  // -ENOSYS: not ours
void rt_as_fix_stat(long fd, void *st, int statx);  // fd's stat result (fd -1: by path)
long rt_binder_dup(long nr, const long a[6]);  // dup2/dup3 with a[1] in the range
void rt_binder_reset(void);  // exec: forget every binder fd

// ---- bpf (bpf.c) --------------------------------------------------------------------
// bpf(2), which apps may not call, emulated for the VM (docs/M4.md, step 2b):
// maps every process of the VM shares, files in .mos/bpf/; pins in the VM's
// /sys/fs/bpf; programs kept, never run.
long rt_bpf(long cmd, long attr, long size);

// ---- the VM's input devices (input.c: guest side; inputsrv.c: the server) -----
// The protocol: input_proto.h. The filter traps evdev ioctls on any fd.
long rt_input_ioctl(long fd, unsigned long cmd, long arg);  // -ENOSYS: not ours
int rt_inputsrv_start(const char *root);  // host code; returns the life line or -errno
int rt_input_client(const char *root, int argc, char **argv);  // mos-run -I

// ---- loader (loader.c) --------------------------------------------------------
struct rt_image {
  uintptr_t base;      // load bias (0 for ET_EXEC)
  uintptr_t entry;     // absolute entry point
  uintptr_t phdr;      // absolute address of the program headers
  size_t phnum, phent;
  char interp[RT_PATH_MAX];  // PT_INTERP, empty if static
};

// Save the host's auxv (read once, before the guest starts) and look in it.
int rt_save_auxv(void);
unsigned long rt_getauxval(unsigned long type);

// Map an ELF file (host path) into memory. Returns 0, or -errno with err set
// to "path: what went wrong".
long rt_load_elf(const char *host_path, struct rt_image *out, char *err, size_t errcap);

// Build a fresh initial stack (argc, argv, envp, auxv) as the kernel would for
// exe (+ interp when it is dynamic). Returns the initial stack pointer.
// The guest's main stack: RT_STACK_SIZE bytes from rt_build_stack, which
// sets rt_stack_start (intercept.c reports it in /proc/self/stat, and
// RLIMIT_STACK no larger, for bionic's view of the main thread's stack).
#define RT_STACK_SIZE (8UL << 20)
extern unsigned long rt_stack_start;
void *rt_build_stack(const struct rt_image *exe, const struct rt_image *interp,
                     char *const argv[], char *const envp[], const char *execfn,
                     char *err, size_t errcap);

// ---- in-process exec (exec.c) -------------------------------------------------
// Record the host's mappings (kept across guest execs) and set up the stack
// exec runs on. Call once, before loading the guest.
int rt_exec_init(void);

// Emulate execve/execveat for the guest, from the SIGSYS handler. Returns
// -errno if the exec fails early (as execve would); does not return on
// success. uc is the handler's ucontext (for the signal mask to keep).
long rt_exec(long dirfd, const char *path, char *const argv[], char *const envp[], long flags, void *uc);
