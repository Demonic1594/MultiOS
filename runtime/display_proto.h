// The VM's display, from its renderer (render/mos_render.cpp) to the app that
// shows it (docs/M3.md, step 4; the test app's VmDisplay.java mirrors this).
//
// The renderer composes the guest's display itself and reads each frame back
// (RGBA, 8 bits per channel, rows top to bottom). It listens on the unix
// socket DISPLAY_SOCK in the VM's .mos/ directory, one app at a time (a new
// connection replaces the old one). All words are 32-bit, little-endian.
//
//   renderer -> app, once:  struct display_hello, with the frames' shared
//                           memory (a memfd of slots * slot_bytes bytes) as
//                           SCM_RIGHTS
//   renderer -> app:        DISPLAY_FRAME: slot `slot` holds frame `seq`
//   app -> renderer:        DISPLAY_RELEASE: done with slot `slot`
//
// The renderer writes only into slots the app has released, and drops a
// frame when there is none: the app holds a slot just long enough to copy
// it out.
#ifndef MOS_DISPLAY_PROTO_H
#define MOS_DISPLAY_PROTO_H

#include <stdint.h>

#define DISPLAY_SOCK "display"
#define DISPLAY_MAGIC 0x44534f4du  // "MOSD"
#define DISPLAY_VERSION 1u
#define DISPLAY_SLOTS 3u

struct display_hello {
  uint32_t magic, version;
  uint32_t width, height, stride;  // pixels, pixels, bytes per row
  uint32_t slots, slot_bytes;
  uint32_t reserved;
};

enum {
  DISPLAY_FRAME = 1,
  DISPLAY_RELEASE = 2,
};

struct display_msg {
  uint32_t type, slot, seq, reserved;
};

#endif
