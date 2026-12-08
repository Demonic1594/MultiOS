// Userland ELF loader: maps a program (and its interpreter, the guest's own
// dynamic linker) the way the kernel's binfmt_elf does, and builds the initial
// stack, so the guest starts exactly as if execve() had run it. No execve:
// Android blocks execve() of app-writable files for apps targeting SDK 29+,
// but still lets them map such files executable (SELinux `execute` on
// app_data_file is allowed for every untrusted_app; only `execute_no_trans`,
// i.e. execve, is not).
//
// Freestanding (rtlib.h): it also runs inside the SIGSYS handler when the
// guest calls execve (exec.c), where the guest's libc owns the thread pointer.
#define _GNU_SOURCE
#include "rtlib.h"

#include <elf.h>
#include <errno.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#define PR_SET_VMA_ANON_NAME 0
#endif
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define STACK_SIZE RT_STACK_SIZE

// ---- host auxv ----------------------------------------------------------------
#define HWCAP2_BTI_ (1UL << 17)
#define HWCAP2_MTE_ (1UL << 18)
#define HWCAP2_MTE3_ (1UL << 22)
struct auxv_pair { unsigned long type, val; };
static struct auxv_pair host_auxv[64];
static int n_host_auxv;

int rt_save_auxv(void) {
  long fd = rt_open("/proc/self/auxv", O_RDONLY);
  if (fd < 0) return (int)fd;
  long n = rt_read(fd, host_auxv, sizeof host_auxv - sizeof *host_auxv);
  rt_close(fd);
  if (n <= 0) return n ? (int)n : -EIO;
  n_host_auxv = (int)(n / (long)sizeof *host_auxv);
  for (int i = 0; i < n_host_auxv; i++)
    if (host_auxv[i].type == AT_NULL) n_host_auxv = i;
  return 0;
}

RT_NOSSP unsigned long rt_getauxval(unsigned long type) {
  for (int i = 0; i < n_host_auxv; i++)
    if (host_auxv[i].type == type) return host_auxv[i].val;
  return 0;
}

// ---- ELF ----------------------------------------------------------------------
RT_NOSSP static long fail(char *err, size_t cap, const char *path, const char *what, long rc) {
  if (err && cap) {
    err[0] = 0;
    rt_strlcat(err, path, cap);
    rt_strlcat(err, ": ", cap);
    rt_strlcat(err, what, cap);
  }
  return rc;
}

RT_NOSSP static int prot_of(uint32_t pf) {
  return (pf & PF_R ? PROT_READ : 0) | (pf & PF_W ? PROT_WRITE : 0) | (pf & PF_X ? PROT_EXEC : 0);
}

// Map [off, off+len) of fd at addr with prot. Falls back to copying into
// anonymous memory if the file can't be mapped executable here (e.g. a noexec
// mount), which then needs anonymous executable memory instead.
RT_NOSSP static long map_segment(long fd, uintptr_t addr, size_t len, long off, int prot) {
  long r = rt_mmap((void *)addr, len, prot, MAP_PRIVATE | MAP_FIXED, fd, off);
  if (!rt_is_err(r)) return 0;
  if (!(prot & PROT_EXEC) || (r != -EACCES && r != -EPERM)) return r;
  r = rt_mmap((void *)addr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
  if (rt_is_err(r)) return r;
  for (size_t done = 0; done < len;) {
    long n = rt_pread(fd, (char *)addr + done, len - done, off + (long)done);
    if (n < 0) return n;
    if (n == 0) break;
    done += (size_t)n;
  }
  return rt_mprotect((void *)addr, len, prot);
}

// Returns 0, or -errno with err set ("path: what").
RT_NOSSP long rt_load_elf(const char *path, struct rt_image *out, char *err, size_t cap) {
  rt_memset(out, 0, sizeof *out);
  long fd = rt_open(path, O_RDONLY);
  if (fd < 0) return fail(err, cap, path, "cannot open", fd);
  long rc;

  Elf64_Ehdr eh;
  if (rt_pread(fd, &eh, sizeof eh, 0) != (long)sizeof eh || !rt_memeq(eh.e_ident, ELFMAG, SELFMAG) ||
      eh.e_ident[EI_CLASS] != ELFCLASS64) {
    rc = fail(err, cap, path, "not a 64-bit ELF file", -ENOEXEC);
    goto out;
  }
#if defined(__aarch64__)
  const int machine = EM_AARCH64;
#else
  const int machine = EM_X86_64;
#endif
  if (eh.e_machine != machine || (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) ||
      eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 64) {
    rc = fail(err, cap, path, "not an executable for this CPU", -ENOEXEC);
    goto out;
  }
  Elf64_Phdr ph[64];
  size_t phsz = eh.e_phnum * sizeof(Elf64_Phdr);
  if (rt_pread(fd, ph, phsz, (long)eh.e_phoff) != (long)phsz) {
    rc = fail(err, cap, path, "truncated program headers", -ENOEXEC);
    goto out;
  }

  const uintptr_t page = rt_getauxval(AT_PAGESZ) ? rt_getauxval(AT_PAGESZ) : 4096;
  uintptr_t lo = UINTPTR_MAX, hi = 0, align = page, phdr_vaddr = 0;
  int have_phdr = 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type == PT_PHDR) {
      phdr_vaddr = ph[i].p_vaddr;
      have_phdr = 1;
    }
    if (ph[i].p_type == PT_INTERP) {
      if (ph[i].p_filesz == 0 || ph[i].p_filesz >= sizeof out->interp ||
          rt_pread(fd, out->interp, ph[i].p_filesz, (long)ph[i].p_offset) != (long)ph[i].p_filesz) {
        rc = fail(err, cap, path, "bad PT_INTERP", -ENOEXEC);
        goto out;
      }
      out->interp[ph[i].p_filesz] = 0;
    }
    if (ph[i].p_type != PT_LOAD) continue;
    if ((ph[i].p_vaddr - ph[i].p_offset) % page) {
      rc = fail(err, cap, path, "segments are aligned for smaller pages than this device's", -ENOEXEC);
      goto out;
    }
    if (ph[i].p_vaddr < lo) lo = ph[i].p_vaddr;
    if (ph[i].p_vaddr + ph[i].p_memsz > hi) hi = ph[i].p_vaddr + ph[i].p_memsz;
    if (ph[i].p_align > align) align = ph[i].p_align;
  }
  if (hi <= lo) {
    rc = fail(err, cap, path, "no loadable segments", -ENOEXEC);
    goto out;
  }
  lo &= ~(page - 1);
  hi = (hi + page - 1) & ~(page - 1);

  // Reserve the whole span (aligned like the kernel would) so segments land
  // at the right distances from each other, then map each one over it.
  uintptr_t bias = 0;
  if (eh.e_type == ET_DYN) {
    size_t span = hi - lo + align;
    long r = rt_mmap(NULL, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (rt_is_err(r)) {
      rc = fail(err, cap, path, "cannot reserve address space", r);
      goto out;
    }
    uintptr_t start = ((uintptr_t)r + align - 1) & ~(align - 1);
    if (start > (uintptr_t)r) rt_munmap((void *)r, start - (uintptr_t)r);
    uintptr_t end = (uintptr_t)r + span;
    if (end > start + (hi - lo)) rt_munmap((void *)(start + (hi - lo)), end - (start + (hi - lo)));
    bias = start - lo;
  } else {
    long r = rt_mmap((void *)lo, hi - lo, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (rt_is_err(r) || (uintptr_t)r != lo) {
      if (!rt_is_err(r)) rt_munmap((void *)r, hi - lo);
      rc = fail(err, cap, path, "its fixed load address is taken (is the launcher PIE?)", rt_is_err(r) ? r : -EEXIST);
      goto out;
    }
  }

  for (int i = 0; i < eh.e_phnum; i++) {
    const Elf64_Phdr *p = &ph[i];
    if (p->p_type != PT_LOAD || p->p_memsz == 0) continue;
    int prot = prot_of(p->p_flags);
    uintptr_t seg = bias + p->p_vaddr;
    uintptr_t map_start = seg & ~(page - 1);
    uintptr_t file_end = seg + p->p_filesz;
    uintptr_t mem_end = seg + p->p_memsz;
    uintptr_t file_map_end = (file_end + page - 1) & ~(page - 1);
    if (p->p_filesz) {
      // The zero-fill below writes to the last file page, so it must be
      // writable as mapped; never re-protect a written file page to
      // executable (SELinux execmod, which SDK 29+ apps lack).
      int zero_tail = p->p_memsz > p->p_filesz && (file_end & (page - 1));
      if (zero_tail && !(prot & PROT_WRITE)) {
        rc = fail(err, cap, path, "read-only segment with bss", -ENOEXEC);
        goto out;
      }
      long r = map_segment(fd, map_start, file_map_end - map_start, (long)(p->p_offset - (seg - map_start)), prot);
      if (r) {
        rc = fail(err, cap, path, "cannot map a segment", r);
        goto out;
      }
      if (zero_tail) rt_memset((void *)file_end, 0, file_map_end - file_end);
    } else {
      file_map_end = map_start;
    }
    uintptr_t mem_map_end = (mem_end + page - 1) & ~(page - 1);
    if (mem_map_end > file_map_end) {
      long z = rt_mmap((void *)file_map_end, mem_map_end - file_map_end, prot,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
      if (rt_is_err(z)) {
        rc = fail(err, cap, path, "cannot map bss", z);
        goto out;
      }
      if (p->p_flags & PF_W)
        rt_prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, z, (long)(mem_map_end - file_map_end), (long)".bss");
    }
    // Without PT_PHDR, the headers are wherever the segment holding them is.
    if (!have_phdr && eh.e_phoff >= p->p_offset && eh.e_phoff + phsz <= p->p_offset + p->p_filesz) {
      phdr_vaddr = p->p_vaddr + (eh.e_phoff - p->p_offset);
      have_phdr = 1;
    }
  }
  if (!have_phdr) {
    rc = fail(err, cap, path, "program headers are not loaded", -ENOEXEC);
    goto out;
  }
  out->base = bias;
  out->entry = bias + eh.e_entry;
  out->phdr = bias + phdr_vaddr;
  out->phnum = eh.e_phnum;
  out->phent = eh.e_phentsize;
  rc = 0;
out:
  rt_close(fd);
  return rc;
}

// ---- initial stack ----------------------------------------------------------
// Layout, high to low: strings and AT_RANDOM bytes; then (16-byte aligned)
// argc, argv[], NULL, envp[], NULL, auxv pairs, AT_NULL.
// The guest's initial stack pointer (where argc is), as the kernel's
// mm->start_stack: what the guest reads as startstack in /proc/self/stat.
unsigned long rt_stack_start;

RT_NOSSP void *rt_build_stack(const struct rt_image *exe, const struct rt_image *interp,
                              char *const argv[], char *const envp[], const char *execfn,
                              char *err, size_t cap) {
  const size_t page = rt_getauxval(AT_PAGESZ) ? rt_getauxval(AT_PAGESZ) : 4096;
  long lo = rt_mmap(NULL, STACK_SIZE + page, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (rt_is_err(lo)) return fail(err, cap, "stack", "cannot allocate", lo), (void *)0;
  rt_mprotect((void *)lo, page, PROT_NONE);  // guard page
  rt_prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, lo + (long)page, STACK_SIZE, (long)"stack_and_tls:main");
  char *top = (char *)lo + page + STACK_SIZE;

  const char *plat = (const char *)rt_getauxval(AT_PLATFORM);
  size_t argc = 0, envc = 0, strsz = rt_strlen(execfn) + 1 + 16 + (plat ? rt_strlen(plat) + 1 : 0);
  for (; argv && argv[argc]; argc++) strsz += rt_strlen(argv[argc]) + 1;
  for (; envp && envp[envc]; envc++) strsz += rt_strlen(envp[envc]) + 1;
  if (strsz > STACK_SIZE / 2) return fail(err, cap, "stack", "arguments too long", -E2BIG), (void *)0;

  struct auxv_pair aux[80];
  int n = 0;
  for (int i = 0; i < n_host_auxv && n < 64; i++) {
    switch (host_auxv[i].type) {
      case AT_PHDR: case AT_PHENT: case AT_PHNUM: case AT_BASE: case AT_ENTRY:
      case AT_EXECFN: case AT_RANDOM: case AT_PLATFORM: case AT_SECURE: case AT_FLAGS:
      case AT_EXECFD: case AT_UID: case AT_EUID: case AT_GID: case AT_EGID:
        continue;  // replaced below
#if defined(__aarch64__)
      case AT_HWCAP2:
        // Without branch protection (BTI) and memory tagging (MTE), as the
        // phones Android 12 shipped on: its linker then maps libraries with
        // PROT_BTI, which the sandbox of the image's WebView (Chromium 91)
        // refuses (it allows them from 94), so every page's renderer died.
        aux[n] = host_auxv[i];
        aux[n++].val &= ~(HWCAP2_BTI_ | HWCAP2_MTE_ | HWCAP2_MTE3_);
        break;
#endif
      default:
        aux[n++] = host_auxv[i];
    }
  }
  char *str = top - strsz;  // strings go here, upwards
  char *s_random = str;
  str += 16;
  long gr = SYS(__NR_getrandom, s_random, 16, 0, 0, 0, 0);
  if (gr != 16) {
    uintptr_t x = (uintptr_t)&gr ^ (uintptr_t)lo;
    for (int i = 0; i < 16; i++) s_random[i] = (char)(x >> (i % 8 * 8));
  }
#define PUT_STR(dst, s)                     \
  do {                                      \
    size_t l_ = rt_strlen(s) + 1;           \
    rt_memcpy(str, (s), l_);                \
    (dst) = str;                            \
    str += l_;                              \
  } while (0)
  char *s_execfn, *s_platform = 0;
  PUT_STR(s_execfn, execfn);
  if (plat) PUT_STR(s_platform, plat);

  aux[n++] = (struct auxv_pair){AT_PHDR, exe->phdr};
  aux[n++] = (struct auxv_pair){AT_PHENT, exe->phent};
  aux[n++] = (struct auxv_pair){AT_PHNUM, exe->phnum};
  aux[n++] = (struct auxv_pair){AT_BASE, interp ? interp->base : 0};
  aux[n++] = (struct auxv_pair){AT_FLAGS, 0};
  aux[n++] = (struct auxv_pair){AT_ENTRY, exe->entry};
  aux[n++] = (struct auxv_pair){AT_SECURE, 0};
  // The guest's credentials (cred.c), not the host app's.
  static const long no_args[6];
  aux[n++] = (struct auxv_pair){AT_UID, (unsigned long)rt_cred_call(__NR_getuid, no_args)};
  aux[n++] = (struct auxv_pair){AT_EUID, (unsigned long)rt_cred_call(__NR_geteuid, no_args)};
  aux[n++] = (struct auxv_pair){AT_GID, (unsigned long)rt_cred_call(__NR_getgid, no_args)};
  aux[n++] = (struct auxv_pair){AT_EGID, (unsigned long)rt_cred_call(__NR_getegid, no_args)};
  aux[n++] = (struct auxv_pair){AT_RANDOM, (uintptr_t)s_random};
  aux[n++] = (struct auxv_pair){AT_EXECFN, (uintptr_t)s_execfn};
  if (s_platform) aux[n++] = (struct auxv_pair){AT_PLATFORM, (uintptr_t)s_platform};
  aux[n++] = (struct auxv_pair){AT_NULL, 0};

  size_t words = 1 + argc + 1 + envc + 1 + 2 * (size_t)n;
  char *sp = (char *)(((uintptr_t)(top - strsz) - words * sizeof(uintptr_t)) & ~(uintptr_t)15);
  uintptr_t *w = (uintptr_t *)sp;
  *w++ = argc;
  for (size_t i = 0; i < argc; i++) PUT_STR(*(char **)w++, argv[i]);
  *w++ = 0;
  for (size_t i = 0; i < envc; i++) PUT_STR(*(char **)w++, envp[i]);
  *w++ = 0;
  rt_memcpy(w, aux, (size_t)n * sizeof *aux);
#undef PUT_STR
  rt_stack_start = (unsigned long)sp;
  return sp;
}
