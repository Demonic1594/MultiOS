// The VM's input devices, guest side (docs/M4.md, step 1; the protocol:
// input_proto.h). A guest process opens /dev/input/eventN, a socket file the
// VM's input server (inputsrv.c) binds: the runtime connects to it instead
// (intercept.c), and the kernel carries the events. The evdev ioctls on
// such a connection are answered here, as the kernel's evdev.c answers them,
// from the device's description in .mos/input/. The filter traps ioctls of
// type 'E' on any fd; a connection to an input device is known by its peer's
// path, and anything else goes to the kernel untouched.
//
// Like the Anbox and twoyi protocols this follows, but under the syscall
// layer: their Android builds patch EventHub to answer these itself; the
// guest here is Google's image, unchanged.
//
// Runs inside the SIGSYS handler: freestanding (see rt.h).
#define _GNU_SOURCE
#include "rtlib.h"
#include "input_proto.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>

#define EV_VERSION_ 0x010001
#define EV_SYN_ 0x00
#define EV_KEY_ 0x01
#define EV_REL_ 0x02
#define EV_ABS_ 0x03
#define EV_MSC_ 0x04
#define EV_SW_ 0x05
#define EV_LED_ 0x11
#define EV_SND_ 0x12
#define EV_FF_ 0x15
#define ABS_MT_SLOT_ 0x2f
#define ABS_MT_TRACKING_ID_ 0x39
#define ABS_MAX_ 0x3f

// The ioctl number's fields (asm-generic/ioctl.h: the same on arm64 and x86_64).
#define NR_(c) ((c) & 0xff)
#define TYPE_(c) (((c) >> 8) & 0xff)
#define SIZE_(c) (((c) >> 16) & 0x3fff)
#define DIR_(c) ((c) >> 30)
#define DIR_WRITE_ 1u
#define DIR_READ_ 2u

// fd's peer, if it is a unix socket bound in a VM's dev/input: the device's
// name (eventN) in name. Returns 1 if so.
RT_NOSSP static int input_name(long fd, char *name, size_t cap) {
  struct sockaddr_un su;
  unsigned int len = sizeof su;
  rt_memset(&su, 0, sizeof su);
  if (SYS(__NR_getpeername, fd, &su, &len, 0, 0, 0) < 0 || su.sun_family != AF_UNIX) return 0;
  size_t n = len > offsetof(struct sockaddr_un, sun_path) ? len - offsetof(struct sockaddr_un, sun_path) : 0;
  if (n > sizeof su.sun_path) n = sizeof su.sun_path;
  static const char dir[] = "/" INPUT_GUEST_DIR "/";
  const size_t dl = sizeof dir - 1;
  for (size_t i = 0; i + dl < n; i++) {
    if (!rt_memeq(su.sun_path + i, dir, dl)) continue;
    size_t k = 0;
    for (size_t j = i + dl; j < n && su.sun_path[j]; j++) {
      if (su.sun_path[j] == '/' || k + 1 >= cap) return 0;
      name[k++] = su.sun_path[j];
    }
    name[k] = 0;
    return k > 0;
  }
  return 0;
}

// The device's description, from .mos/input/<name> (through the root fd).
RT_NOSSP static int load_dev(const char *name, struct input_dev *d) {
  if (rt_root_fd < 0) return 0;
  char p[96] = ".mos/" INPUT_DIR "/";
  rt_strlcat(p, name, sizeof p);
  long fd = SYS(__NR_openat, rt_root_fd, p, O_RDONLY | O_CLOEXEC, 0, 0, 0);
  if (fd < 0) return 0;
  long r = rt_pread(fd, d, sizeof *d, 0);
  rt_close(fd);
  return r == (long)sizeof *d && d->magic == INPUT_MAGIC && d->version == INPUT_VERSION;
}

// A string or bit map to the caller, as the kernel's str_to_user and
// bits_to_user: as much as fits, and how much that was.
RT_NOSSP static long to_user(long arg, const void *src, size_t n, size_t cap) {
  if (n > cap) n = cap;
  rt_memcpy((void *)arg, src, n);
  return (long)n;
}
RT_NOSSP static long str_to_user(long arg, const char *s, size_t field, size_t cap) {
  size_t n = 0;
  while (n < field && s[n]) n++;
  if (!n) return -ENOENT;
  if (n + 1 > cap) return to_user(arg, s, cap, cap);
  to_user(arg, s, n, cap);
  ((char *)arg)[n] = 0;
  return (long)n + 1;
}
RT_NOSSP static long zeros_to_user(long arg, size_t n, size_t cap) {
  if (n > cap) n = cap;
  rt_memset((void *)arg, 0, n);
  return (long)n;
}

RT_NOSSP static int bit(const uint8_t *map, unsigned b) { return (map[b / 8] >> (b % 8)) & 1; }

RT_NOSSP static long eviocgbit(const struct input_dev *d, unsigned ev, long arg, size_t cap) {
  switch (ev) {
    case 0: return to_user(arg, d->ev, sizeof d->ev, cap);
    case EV_KEY_: return to_user(arg, d->key, sizeof d->key, cap);
    case EV_REL_: return to_user(arg, d->rel, sizeof d->rel, cap);
    case EV_ABS_: return to_user(arg, d->abs, sizeof d->abs, cap);
    case EV_MSC_: return to_user(arg, d->msc, sizeof d->msc, cap);
    case EV_LED_: return to_user(arg, d->led, sizeof d->led, cap);
    case EV_SND_: return to_user(arg, d->snd, sizeof d->snd, cap);
    case EV_FF_: return to_user(arg, d->ff, sizeof d->ff, cap);
    case EV_SW_: return to_user(arg, d->sw, sizeof d->sw, cap);
    default: return -EINVAL;
  }
}

// EVIOCGMTSLOTS: { u32 code; s32 values[slots] }. No contact is held: every
// tracking id is -1, every other value 0.
RT_NOSSP static long eviocgmtslots(const struct input_dev *d, long arg, size_t cap) {
  if (cap < 4) return -EINVAL;
  uint32_t code = *(const uint32_t *)arg;
  if (code < ABS_MT_SLOT_ + 1 || code > ABS_MAX_ || !bit(d->abs, code)) return -EINVAL;
  size_t slots = (size_t)d->absinfo[ABS_MT_SLOT_].maximum + 1, n = (cap - 4) / 4;
  int32_t *v = (int32_t *)(arg + 4);
  for (size_t i = 0; i < n && i < slots; i++) v[i] = code == ABS_MT_TRACKING_ID_ ? -1 : 0;
  return 0;
}

RT_NOSSP long rt_input_ioctl(long fd, unsigned long cmd, long arg) {
  unsigned int c = (unsigned int)cmd;
  if (TYPE_(c) != 'E') return -ENOSYS;
  char name[32];
  if (!input_name(fd, name, sizeof name)) return -ENOSYS;
  struct input_dev d;
  if (!load_dev(name, &d)) return -ENODEV;
  unsigned nr = NR_(c), dir = DIR_(c);
  size_t size = SIZE_(c);
  if (dir == DIR_READ_) {
    switch (nr) {
      case 0x01:  // EVIOCGVERSION
        *(int *)arg = EV_VERSION_;
        return 0;
      case 0x02: {  // EVIOCGID
        uint16_t id[4] = {d.bustype, d.vendor, d.product, d.id_version};
        rt_memcpy((void *)arg, id, sizeof id);
        return 0;
      }
      case 0x03: {  // EVIOCGREP
        unsigned int rep[2] = {250, 33};
        rt_memcpy((void *)arg, rep, sizeof rep);
        return 0;
      }
      case 0x06: return str_to_user(arg, d.name, sizeof d.name, size);  // EVIOCGNAME
      case 0x07: return str_to_user(arg, d.phys, sizeof d.phys, size);  // EVIOCGPHYS
      case 0x08: return str_to_user(arg, d.uniq, sizeof d.uniq, size);  // EVIOCGUNIQ
      case 0x09: return to_user(arg, d.prop, sizeof d.prop, size);      // EVIOCGPROP
      case 0x0a: return eviocgmtslots(&d, arg, size);                    // EVIOCGMTSLOTS
      case 0x18: return zeros_to_user(arg, sizeof d.key, size);  // EVIOCGKEY: nothing pressed
      case 0x19: return zeros_to_user(arg, sizeof d.led, size);  // EVIOCGLED
      case 0x1a: return zeros_to_user(arg, sizeof d.snd, size);  // EVIOCGSND
      case 0x1b: return zeros_to_user(arg, sizeof d.sw, size);   // EVIOCGSW
      case 0x84:  // EVIOCGEFFECTS: no force feedback
        *(int *)arg = 0;
        return 0;
    }
    if (nr >= 0x20 && nr < 0x40) return eviocgbit(&d, nr - 0x20, arg, size);
    if (nr >= 0x40 && nr < 0x80) {  // EVIOCGABS
      unsigned a = nr - 0x40;
      if (!bit(d.abs, a)) return -EINVAL;
      struct input_dev_abs ai = d.absinfo[a];
      if (a >= ABS_MT_SLOT_) ai.value = a == ABS_MT_TRACKING_ID_ ? -1 : 0;
      to_user(arg, &ai, sizeof ai, size);
      return 0;
    }
    return -EINVAL;
  }
  if (dir == DIR_WRITE_) {
    switch (nr) {
      case 0x03:  // EVIOCSREP
      case 0x90:  // EVIOCGRAB
      case 0x91:  // EVIOCREVOKE
      case 0x93:  // EVIOCSMASK
        return 0;
      case 0xa0: {  // EVIOCSCLOCKID: events are stamped CLOCK_MONOTONIC whatever is asked
        int clk = *(const int *)arg;
        return clk == CLOCK_REALTIME || clk == CLOCK_MONOTONIC || clk == CLOCK_BOOTTIME ? 0 : -EINVAL;
      }
      case 0x80:  // EVIOCSFF
      case 0x81:  // EVIOCRMFF
        return -ENOSYS;
    }
    if (nr >= 0xc0) return bit(d.abs, nr - 0xc0) ? 0 : -EINVAL;  // EVIOCSABS
    return -EINVAL;
  }
  return -EINVAL;
}
