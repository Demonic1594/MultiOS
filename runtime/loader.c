// Userland ELF loader: maps a program (and its interpreter, the guest's own
// dynamic linker) the way the kernel's binfmt_elf does, and builds the initial
// stack, so the guest starts exactly as if execve() had run it. No execve:
// Android blocks execve() of app-writable files for apps targeting SDK 29+,
// but still lets them map such files executable (SELinux `execute` on
// app_data_file is allowed for every untrusted_app; only `execute_no_trans`,
// i.e. execve, is not).
//
// Runs before the guest starts; may use the host libc.
#define _GNU_SOURCE
#include "rt.h"

#include <alloca.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <unistd.h>

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#define PR_SET_VMA_ANON_NAME 0
#endif

#define STACK_SIZE (8UL << 20)

static void fail(char *err, size_t cap, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(err, cap, fmt, ap);
  va_end(ap);
}

static int prot_of(uint32_t pf) {
  return (pf & PF_R ? PROT_READ : 0) | (pf & PF_W ? PROT_WRITE : 0) | (pf & PF_X ? PROT_EXEC : 0);
}

// Map [off, off+len) of fd at addr with prot. Falls back to copying into
// anonymous memory if the file can't be mapped executable here (e.g. a noexec
// mount), which then needs anonymous executable memory instead.
static int map_segment(int fd, uintptr_t addr, size_t len, off_t off, int prot) {
  void *p = mmap((void *)addr, len, prot, MAP_PRIVATE | MAP_FIXED, fd, off);
  if (p != MAP_FAILED) return 0;
  if (!(prot & PROT_EXEC) || (errno != EACCES && errno != EPERM)) return -1;
  p = mmap((void *)addr, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
  if (p == MAP_FAILED) return -1;
  for (size_t done = 0; done < len;) {
    ssize_t n = pread(fd, (char *)addr + done, len - done, off + (off_t)done);
    if (n < 0) return -1;
    if (n == 0) break;
    done += (size_t)n;
  }
  return mprotect((void *)addr, len, prot);
}

int rt_load_elf(const char *path, struct rt_image *out, char *err, size_t cap) {
  memset(out, 0, sizeof *out);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return fail(err, cap, "%s: %s", path, strerror(errno)), -1;

  Elf64_Ehdr eh;
  if (pread(fd, &eh, sizeof eh, 0) != (ssize_t)sizeof eh || memcmp(eh.e_ident, ELFMAG, SELFMAG) ||
      eh.e_ident[EI_CLASS] != ELFCLASS64) {
    close(fd);
    return fail(err, cap, "%s: not a 64-bit ELF file", path), -1;
  }
#if defined(__aarch64__)
  const int machine = EM_AARCH64;
#else
  const int machine = EM_X86_64;
#endif
  if (eh.e_machine != machine || (eh.e_type != ET_EXEC && eh.e_type != ET_DYN) ||
      eh.e_phentsize != sizeof(Elf64_Phdr) || eh.e_phnum == 0 || eh.e_phnum > 64) {
    close(fd);
    return fail(err, cap, "%s: not an executable for this CPU", path), -1;
  }
  Elf64_Phdr ph[64];
  size_t phsz = eh.e_phnum * sizeof(Elf64_Phdr);
  if (pread(fd, ph, phsz, (off_t)eh.e_phoff) != (ssize_t)phsz) {
    close(fd);
    return fail(err, cap, "%s: truncated program headers", path), -1;
  }

  const uintptr_t page = (uintptr_t)getauxval(AT_PAGESZ);
  uintptr_t lo = UINTPTR_MAX, hi = 0, align = page, phdr_vaddr = 0;
  int have_phdr = 0;
  for (int i = 0; i < eh.e_phnum; i++) {
    if (ph[i].p_type == PT_PHDR) { phdr_vaddr = ph[i].p_vaddr; have_phdr = 1; }
    if (ph[i].p_type == PT_INTERP) {
      if (ph[i].p_filesz == 0 || ph[i].p_filesz >= sizeof out->interp ||
          pread(fd, out->interp, ph[i].p_filesz, (off_t)ph[i].p_offset) != (ssize_t)ph[i].p_filesz) {
        close(fd);
        return fail(err, cap, "%s: bad PT_INTERP", path), -1;
      }
      out->interp[ph[i].p_filesz] = 0;
    }
    if (ph[i].p_type != PT_LOAD) continue;
    if ((ph[i].p_vaddr - ph[i].p_offset) % page) {
      close(fd);
      return fail(err, cap, "%s: segments are aligned to less than this device's %lu-byte pages",
                  path, (unsigned long)page), -1;
    }
    if (ph[i].p_vaddr < lo) lo = ph[i].p_vaddr;
    if (ph[i].p_vaddr + ph[i].p_memsz > hi) hi = ph[i].p_vaddr + ph[i].p_memsz;
    if (ph[i].p_align > align) align = ph[i].p_align;
  }
  if (hi <= lo) {
    close(fd);
    return fail(err, cap, "%s: no loadable segments", path), -1;
  }
  lo &= ~(page - 1);
  hi = (hi + page - 1) & ~(page - 1);

  // Reserve the whole span (aligned like the kernel would) so segments land
  // at the right distances from each other, then map each one over it.
  uintptr_t bias = 0;
  if (eh.e_type == ET_DYN) {
    size_t span = hi - lo + align;
    void *r = mmap(NULL, span, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (r == MAP_FAILED) {
      close(fd);
      return fail(err, cap, "%s: cannot reserve %zu bytes", path, span), -1;
    }
    uintptr_t start = ((uintptr_t)r + align - 1) & ~(align - 1);
    if (start > (uintptr_t)r) munmap(r, start - (uintptr_t)r);
    uintptr_t end = (uintptr_t)r + span;
    if (end > start + (hi - lo)) munmap((void *)(start + (hi - lo)), end - (start + (hi - lo)));
    bias = start - lo;
  } else {
    void *r = mmap((void *)lo, hi - lo, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (r == MAP_FAILED || (uintptr_t)r != lo) {
      close(fd);
      return fail(err, cap, "%s: fixed address %#lx is taken", path, (unsigned long)lo), -1;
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
      // The zero-fill below writes to the last file page, so map it writable
      // first; never re-protect a file page to executable after writing it
      // (that needs SELinux execmod, which apps targeting SDK 29+ lack).
      int zero_tail = p->p_memsz > p->p_filesz && (file_end & (page - 1));
      if (zero_tail && !(prot & PROT_WRITE)) {
        close(fd);
        return fail(err, cap, "%s: read-only segment with bss", path), -1;
      }
      if (map_segment(fd, map_start, file_map_end - map_start, (off_t)(p->p_offset - (seg - map_start)), prot)) {
        int e = errno;
        close(fd);
        return fail(err, cap, "%s: mmap segment: %s", path, strerror(e)), -1;
      }
      if (zero_tail) memset((void *)file_end, 0, file_map_end - file_end);
    } else {
      file_map_end = map_start;
    }
    uintptr_t mem_map_end = (mem_end + page - 1) & ~(page - 1);
    if (mem_map_end > file_map_end) {
      void *z = mmap((void *)file_map_end, mem_map_end - file_map_end, prot,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
      if (z == MAP_FAILED) {
        close(fd);
        return fail(err, cap, "%s: mmap bss: %s", path, strerror(errno)), -1;
      }
      if (p->p_flags & PF_W) prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, z, mem_map_end - file_map_end, ".bss");
    }
    // Without PT_PHDR, the headers are wherever the segment holding them is.
    if (!have_phdr && eh.e_phoff >= p->p_offset && eh.e_phoff + phsz <= p->p_offset + p->p_filesz) {
      phdr_vaddr = p->p_vaddr + (eh.e_phoff - p->p_offset);
      have_phdr = 1;
    }
  }
  close(fd);
  if (!have_phdr) return fail(err, cap, "%s: program headers are not loaded", path), -1;

  out->base = bias;
  out->entry = bias + eh.e_entry;
  out->phdr = bias + phdr_vaddr;
  out->phnum = eh.e_phnum;
  out->phent = eh.e_phentsize;
  return 0;
}

// ---- initial stack ----------------------------------------------------------
// Layout, high to low: strings and AT_RANDOM bytes; then (16-byte aligned)
// argc, argv[], NULL, envp[], NULL, auxv pairs, AT_NULL.
struct auxv_pair { unsigned long type, val; };

static int read_host_auxv(struct auxv_pair *v, int max) {
  int fd = open("/proc/self/auxv", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t n = read(fd, v, (size_t)max * sizeof *v);
  close(fd);
  if (n <= 0) return -1;
  int count = (int)(n / (ssize_t)sizeof *v);
  for (int i = 0; i < count; i++)
    if (v[i].type == AT_NULL) return i;
  return count;
}

void *rt_build_stack(const struct rt_image *exe, const struct rt_image *interp,
                     char *const argv[], char *const envp[], const char *execfn,
                     char *err, size_t cap) {
  const size_t page = (size_t)getauxval(AT_PAGESZ);
  char *lo = mmap(NULL, STACK_SIZE + page, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
  if (lo == MAP_FAILED) return fail(err, cap, "stack: %s", strerror(errno)), NULL;
  mprotect(lo, page, PROT_NONE);  // guard page
  prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, lo + page, STACK_SIZE, "stack_and_tls:main");
  char *top = lo + page + STACK_SIZE;

  int argc = 0, envc = 0;
  while (argv[argc]) argc++;
  while (envp[envc]) envc++;

  struct auxv_pair host[64];
  int nhost = read_host_auxv(host, 64);
  if (nhost < 0) return fail(err, cap, "cannot read /proc/self/auxv"), NULL;

  // Copy strings to the top of the new stack.
  char *sp = top;
#define PUSH_STR(s) (sp -= strlen(s) + 1, memcpy(sp, (s), strlen(s) + 1), sp)
  char *s_execfn = PUSH_STR(execfn);
  char *s_platform = NULL;
  const char *plat = (const char *)getauxval(AT_PLATFORM);
  if (plat) s_platform = PUSH_STR(plat);
  char **s_argv = alloca(sizeof(char *) * (size_t)argc);
  char **s_envp = alloca(sizeof(char *) * (size_t)envc);
  for (int i = argc - 1; i >= 0; i--) s_argv[i] = PUSH_STR(argv[i]);
  for (int i = envc - 1; i >= 0; i--) s_envp[i] = PUSH_STR(envp[i]);
#undef PUSH_STR
  sp = (char *)((uintptr_t)sp & ~(uintptr_t)15);
  sp -= 16;
  char *s_random = sp;
  if (getrandom(s_random, 16, 0) != 16) {
    for (int i = 0; i < 16; i++) s_random[i] = (char)(rand() ^ (uintptr_t)&i);
  }

  struct auxv_pair aux[80];
  int n = 0;
  for (int i = 0; i < nhost && n < 64; i++) {
    switch (host[i].type) {
      case AT_PHDR: case AT_PHENT: case AT_PHNUM: case AT_BASE: case AT_ENTRY:
      case AT_EXECFN: case AT_RANDOM: case AT_PLATFORM: case AT_SECURE: case AT_FLAGS:
      case AT_EXECFD:
        continue;  // replaced below
      default:
        aux[n++] = host[i];
    }
  }
  aux[n++] = (struct auxv_pair){AT_PHDR, exe->phdr};
  aux[n++] = (struct auxv_pair){AT_PHENT, exe->phent};
  aux[n++] = (struct auxv_pair){AT_PHNUM, exe->phnum};
  aux[n++] = (struct auxv_pair){AT_BASE, interp ? interp->base : 0};
  aux[n++] = (struct auxv_pair){AT_FLAGS, 0};
  aux[n++] = (struct auxv_pair){AT_ENTRY, exe->entry};
  aux[n++] = (struct auxv_pair){AT_SECURE, 0};
  aux[n++] = (struct auxv_pair){AT_RANDOM, (uintptr_t)s_random};
  aux[n++] = (struct auxv_pair){AT_EXECFN, (uintptr_t)s_execfn};
  if (s_platform) aux[n++] = (struct auxv_pair){AT_PLATFORM, (uintptr_t)s_platform};
  aux[n++] = (struct auxv_pair){AT_NULL, 0};

  size_t words = 1 + (size_t)argc + 1 + (size_t)envc + 1 + 2 * (size_t)n;
  sp -= words * sizeof(uintptr_t);
  sp = (char *)((uintptr_t)sp & ~(uintptr_t)15);
  uintptr_t *w = (uintptr_t *)sp;
  *w++ = (uintptr_t)argc;
  for (int i = 0; i < argc; i++) *w++ = (uintptr_t)s_argv[i];
  *w++ = 0;
  for (int i = 0; i < envc; i++) *w++ = (uintptr_t)s_envp[i];
  *w++ = 0;
  memcpy(w, aux, (size_t)n * sizeof *aux);
  return sp;
}
