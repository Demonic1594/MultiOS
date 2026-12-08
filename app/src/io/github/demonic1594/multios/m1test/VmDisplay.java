package io.github.demonic1594.multios.m1test;

import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.RectF;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.SystemClock;
import android.view.MotionEvent;
import android.view.SurfaceHolder;
import android.view.SurfaceView;

import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;

/**
 * A VM's display in the app's window (docs/M3.md, step 4). The VM's renderer
 * composes the guest's display, reads each frame back and offers it on the
 * VM's display socket, .mos/display, through a ring of frames in shared
 * memory (the protocol: runtime/display_proto.h). This view connects there,
 * copies each frame into a bitmap, hands the slot back and draws the bitmap,
 * scaled to fit. It connects again whenever the VM (re)starts, until
 * {@link #stop()}; the last frame stays on screen.
 *
 * <p>Touches on the frame go to the VM's touchscreen (docs/M4.md, step 1):
 * pointer actions in display pixels, as lines of text on the VM's input
 * socket, .mos/input/ctl (the protocol: runtime/input_proto.h).
 */
final class VmDisplay extends SurfaceView implements SurfaceHolder.Callback {
  // runtime/display_proto.h
  private static final int MAGIC = 0x44534f4d, VERSION = 1, FRAME = 1, RELEASE = 2;
  private static final int HELLO_BYTES = 32, MSG_BYTES = 16;
  private static final int POINTERS = 10;  // runtime/input_proto.h

  private final Object drawLock = new Object();
  private final Paint paint = new Paint(Paint.FILTER_BITMAP_FLAG);
  private volatile Thread thread;
  private volatile LocalSocket socket;
  private volatile boolean surfaceReady;
  private Bitmap last;  // drawLock
  private final RectF shown = new RectF();  // where last is drawn (drawLock)
  private final Object inputLock = new Object();
  private volatile String inputPath;
  private LocalSocket input;  // inputLock
  private OutputStream inputOut;  // inputLock
  private volatile long touches;
  private volatile long frames, firstAt, lastAt;
  private volatile double brightest;  // the most lit of the frames sampled (every 8th)
  private volatile String status = "not connected";

  VmDisplay(Context c) {
    super(c);
    getHolder().addCallback(this);
  }

  /** Show the display whose socket is at path (a VM's .mos/display). */
  synchronized void start(String path) {
    stop();
    clear();  // never another VM's last frame: black until this one's first
    frames = 0;
    touches = 0;
    brightest = 0;
    inputPath = new File(new File(path).getParentFile(), "input/ctl").getPath();
    status = "waiting for " + path;
    Thread t = new Thread(() -> run(path), "vm-display");
    thread = t;
    t.start();
  }

  synchronized void stop() {
    inputPath = null;
    closeInput();
    Thread t = thread;
    thread = null;
    if (t == null) return;
    LocalSocket s = socket;
    if (s != null) {
      try {
        s.shutdownInput();
      } catch (IOException ignored) {
      }
    }
    t.interrupt();
    try {
      t.join(2000);
    } catch (InterruptedException ignored) {
      Thread.currentThread().interrupt();
    }
  }

  long frames() {
    return frames;
  }

  /** Touches (first fingers down) sent to the VM's touchscreen. */
  long touches() {
    return touches;
  }

  /** Frames drawn a second, from the first to the last. */
  double fps() {
    long n = frames, dt = lastAt - firstAt;
    return n > 1 && dt > 0 ? (n - 1) * 1000.0 / dt : 0;
  }

  String status() {
    return status;
  }

  /** The part of the last frame's pixels that aren't black (sampled). */
  double litFraction() {
    synchronized (drawLock) {
      return last == null ? 0 : lit(last);
    }
  }

  /**
   * The same for the most lit frame of every 8th since {@link #start}: a frame that happens to be
   * dark last (the boot animation's logo is mostly dark) doesn't mean none was drawn.
   */
  double brightestFraction() {
    return Math.max(brightest, litFraction());
  }

  private static double lit(Bitmap b) {
    int w = b.getWidth(), h = b.getHeight(), lit = 0, all = 0;
    int[] row = new int[w];
    for (int y = 0; y < h; y += 4) {
      b.getPixels(row, 0, w, 0, y, w, 1);
      for (int x = 0; x < w; x += 2, all++) {
        if ((row[x] & 0xffffff) != 0) lit++;
      }
    }
    return all > 0 ? (double) lit / all : 0;
  }

  /** The last frame, as a PNG. */
  boolean saveLast(java.io.File f) {
    synchronized (drawLock) {
      if (last == null) return false;
      try (FileOutputStream o = new FileOutputStream(f)) {
        return last.compress(Bitmap.CompressFormat.PNG, 100, o);
      } catch (IOException e) {
        return false;
      }
    }
  }

  private void run(String path) {
    while (thread == Thread.currentThread()) {
      try (LocalSocket s = new LocalSocket()) {
        s.connect(new LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM));
        socket = s;
        serve(s);
      } catch (IOException e) {
        if (frames > 0) status = "the VM went away (" + e.getMessage() + ")";
      } finally {
        socket = null;
      }
      SystemClock.sleep(200);  // not there yet, or the VM went away: try again
    }
  }

  private void serve(LocalSocket s) throws IOException {
    InputStream in = s.getInputStream();
    OutputStream out = s.getOutputStream();
    ByteBuffer hello = read(in, HELLO_BYTES);
    FileDescriptor[] fds = s.getAncillaryFileDescriptors();
    if (hello.getInt(0) != MAGIC || hello.getInt(4) != VERSION || fds == null || fds.length != 1) {
      throw new IOException("not a MultiOS display");
    }
    int w = hello.getInt(8), h = hello.getInt(12), stride = hello.getInt(16);
    int slots = hello.getInt(20), slotBytes = hello.getInt(24);
    if (stride != w * 4 || slotBytes < stride * h) throw new IOException("unexpected frame layout");
    MappedByteBuffer mem;
    try (FileInputStream f = new FileInputStream(fds[0])) {  // the mapping outlives the fd
      mem = f.getChannel().map(FileChannel.MapMode.READ_ONLY, 0, (long) slots * slotBytes);
    }
    status = "connected, " + w + "x" + h;
    Bitmap bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
    bmp.setHasAlpha(false);  // the display is opaque, whatever its alpha bytes say
    ByteBuffer release = ByteBuffer.allocate(MSG_BYTES).order(ByteOrder.LITTLE_ENDIAN);
    for (;;) {
      ByteBuffer m = read(in, MSG_BYTES);
      int slot = m.getInt(4);
      if (m.getInt(0) != FRAME || slot < 0 || slot >= slots) continue;
      ByteBuffer px = mem.duplicate();
      px.position(slot * slotBytes).limit(slot * slotBytes + stride * h);
      synchronized (drawLock) {
        bmp.copyPixelsFromBuffer(px);  // RGBA bytes, as ARGB_8888 keeps them
        last = bmp;
        if (frames % 8 == 0) brightest = Math.max(brightest, lit(bmp));
      }
      release.putInt(0, RELEASE).putInt(4, slot).putInt(8, 0).putInt(12, 0);
      out.write(release.array());
      long now = SystemClock.uptimeMillis();
      if (frames == 0) firstAt = now;
      lastAt = now;
      frames++;
      draw();
    }
  }

  private static ByteBuffer read(InputStream in, int n) throws IOException {
    byte[] b = new byte[n];
    for (int off = 0; off < n; ) {
      int r = in.read(b, off, n - off);
      if (r < 0) throw new IOException("the display closed");
      off += r;
    }
    return ByteBuffer.wrap(b).order(ByteOrder.LITTLE_ENDIAN);
  }

  /** Drop the last frame and paint the window black. */
  private void clear() {
    synchronized (drawLock) {
      last = null;
      if (!surfaceReady) return;
      SurfaceHolder holder = getHolder();
      Canvas c = holder.lockHardwareCanvas();
      if (c == null) return;
      c.drawColor(Color.BLACK);
      holder.unlockCanvasAndPost(c);
    }
  }

  private void draw() {
    synchronized (drawLock) {
      if (!surfaceReady || last == null) return;
      SurfaceHolder holder = getHolder();
      Canvas c = holder.lockHardwareCanvas();
      if (c == null) return;
      try {
        c.drawColor(Color.BLACK);
        float sc = Math.min(c.getWidth() / (float) last.getWidth(), c.getHeight() / (float) last.getHeight());
        float dw = last.getWidth() * sc, dh = last.getHeight() * sc;
        float x = (c.getWidth() - dw) / 2, y = (c.getHeight() - dh) / 2;
        shown.set(x, y, x + dw, y + dh);
        c.drawBitmap(last, null, shown, paint);
      } finally {
        holder.unlockCanvasAndPost(c);
      }
    }
  }

  // ---- touch ------------------------------------------------------------------
  @Override
  public boolean onTouchEvent(MotionEvent e) {
    if (inputPath == null) return false;
    StringBuilder sb = new StringBuilder();
    int action = e.getActionMasked();
    switch (action) {
      case MotionEvent.ACTION_DOWN:
      case MotionEvent.ACTION_POINTER_DOWN:
        pointer(sb, 'd', e, e.getActionIndex());
        break;
      case MotionEvent.ACTION_MOVE:
        for (int i = 0; i < e.getPointerCount(); i++) pointer(sb, 'm', e, i);
        break;
      case MotionEvent.ACTION_UP:
      case MotionEvent.ACTION_POINTER_UP: {
        int id = e.getPointerId(e.getActionIndex());
        if (id < POINTERS) sb.append("u ").append(id).append('\n');
        break;
      }
      case MotionEvent.ACTION_CANCEL:
        sb.append("c\n");
        break;
      default:
        return true;
    }
    if (sb.length() > 0 && send(sb.toString()) && action == MotionEvent.ACTION_DOWN) touches++;
    return true;
  }

  // "op id x y", with the view's point in display pixels (the server clamps
  // points off the frame to its edge).
  private void pointer(StringBuilder sb, char op, MotionEvent e, int i) {
    int id = e.getPointerId(i);
    if (id >= POINTERS) return;
    int x, y;
    synchronized (drawLock) {
      if (last == null || shown.isEmpty()) return;
      x = (int) ((e.getX(i) - shown.left) * last.getWidth() / shown.width());
      y = (int) ((e.getY(i) - shown.top) * last.getHeight() / shown.height());
    }
    sb.append(op).append(' ').append(id).append(' ').append(x).append(' ').append(y).append('\n');
  }

  // A few bytes to a local socket whose server always reads: fine on the UI
  // thread. Connects on first use and after the VM restarts.
  private boolean send(String lines) {
    String path = inputPath;
    if (path == null) return false;
    synchronized (inputLock) {
      try {
        if (input == null) {
          LocalSocket s = new LocalSocket();
          s.connect(new LocalSocketAddress(path, LocalSocketAddress.Namespace.FILESYSTEM));
          input = s;
          inputOut = s.getOutputStream();
        }
        inputOut.write(lines.getBytes(StandardCharsets.US_ASCII));
        return true;
      } catch (IOException ex) {
        closeInput();
        return false;
      }
    }
  }

  private void closeInput() {
    synchronized (inputLock) {
      if (input != null) {
        try {
          input.close();
        } catch (IOException ignored) {
        }
      }
      input = null;
      inputOut = null;
    }
  }

  @Override
  public void surfaceCreated(SurfaceHolder holder) {
    synchronized (drawLock) {
      surfaceReady = true;
    }
    draw();
  }

  @Override
  public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {
    draw();
  }

  @Override
  public void surfaceDestroyed(SurfaceHolder holder) {
    synchronized (drawLock) {
      surfaceReady = false;
    }
  }
}
