// The hand-over of the goldfish pipe's graphics connections from the pipe
// server (pipesrv.c) to the VM's renderer (render/mos_render.cpp, docs/M3.md).
//
// The renderer listens on the unix socket RENDER_SOCK in the VM's .mos/
// directory. For each guest connection to a graphics service the pipe server
// connects there once and sends one message: a struct render_hello, the
// `n` bytes the guest already wrote after the service name, and the guest's
// connection as SCM_RIGHTS. It then closes its own copy: from there on the
// guest talks to the renderer directly, as the emulator's pipe services
// would answer it.
#ifndef MOS_RENDER_PROTO_H
#define MOS_RENDER_PROTO_H

#include <stdint.h>

#define RENDER_SOCK "render"

enum {
  RENDER_OPENGLES = 1,  // "opengles": GLES and renderControl calls
  RENDER_PROCESS = 2,   // "GLProcessPipe": the guest process's id for the renderer
  RENDER_REFCOUNT = 3,  // "refcount": a color buffer's handle, freed when this closes
};

struct render_hello {
  uint32_t service;  // RENDER_*
  int32_t pid;       // the guest process (the host's pid)
  char who[24];      // its name, for the log
  uint32_t n;        // bytes that follow
};

#endif
