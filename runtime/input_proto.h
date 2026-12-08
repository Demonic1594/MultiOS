// The VM's input devices (docs/M4.md, step 1): the server (inputsrv.c) and
// the runtime's guest side (input.c, intercept.c) agree on this.
//
// A device is a unix socket file in the VM's /dev/input, eventN, which the
// server binds at boot. A guest open of it connects to it (intercept.c); the
// server then writes struct input_event records (the guest's 64-bit layout:
// a timeval of two longs, type, code, value: 24 bytes) on the connection,
// CLOCK_MONOTONIC. The handler answers the evdev ioctls on such a connection
// from the device's description, struct input_dev below, which the server
// writes to .mos/input/eventN before binding. Little-endian, as every host.
//
// Clients (the app, tests, scripts) drive the devices on .mos/input/ctl, a
// unix socket of lines of text:
//
//   d ID X Y     pointer ID (0 to 9) goes down at X, Y (display pixels)
//   m ID X Y     it moves
//   u ID         it goes up
//   c            every pointer goes up (a cancel)
//
// The server answers nothing. Each line is one frame of the touchscreen's
// multi-touch protocol B (slots), ended by SYN_REPORT.
#ifndef MOS_INPUT_PROTO_H
#define MOS_INPUT_PROTO_H

#include <stdint.h>

#define INPUT_DIR "input"     // in .mos/
#define INPUT_CTL "ctl"       // .mos/input/ctl
#define INPUT_GUEST_DIR "dev/input"
#define INPUT_TOUCH "event0"  // the touchscreen: dev/input/event0, .mos/input/event0
#define INPUT_MAGIC 0x49534f4du  // "MOSI"
#define INPUT_VERSION 1u
#define INPUT_POINTERS 10

// The display the touchscreen covers: the VM's renderer's default display
// (render/mos_render.cpp, -s).
#define INPUT_DISPLAY_W 720
#define INPUT_DISPLAY_H 1280

struct input_dev_abs {  // struct input_absinfo
  int32_t value, minimum, maximum, fuzz, flat, resolution;
};

// Bit maps are in the kernel's layout (arrays of 64-bit longs) and sizes, so
// EVIOCGBIT answers with as many bytes as the kernel would.
struct input_dev {
  uint32_t magic, version;
  char name[80], phys[80], uniq[80];
  uint16_t bustype, vendor, product, id_version;  // struct input_id
  uint32_t driver_version;
  uint8_t ev[8], key[96], rel[8], abs[8], msc[8], led[8], snd[8], ff[16], sw[8], prop[8];
  struct input_dev_abs absinfo[64];
};

#endif
