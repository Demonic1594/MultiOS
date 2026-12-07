package io.github.demonic1594.multios.m1test;

import android.os.SystemClock;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * The full Android 12 image in the app (docs/M4.md, step 4). The image is
 * Google's own emulator system image, which the app fetches from the SDK's
 * download server once (the zip and SHA-1 ci/guest.sh uses, in the asset
 * image.txt) and stages into a guest tree on the phone with mos-unpack
 * (tools/unpack.c). The VM's configuration comes from the asset overlay.tar.gz
 * (mkguest --overlay), unpacked on top. The tree is staged again when the
 * image, the overlay or mos-unpack changes; the zip stays for that.
 *
 * <p>The VM then boots with the renderer, its display in the app's window
 * with touch. Once it reports sys.boot_completed it opens a page in WebView
 * and goes back to the home screen. Then (or after a time limit) the
 * app takes the guest's log: a summary goes to the output, the whole log to
 * Download/multios-full-logcat.txt, the last frame to files/full-vm.png, the
 * output so far to Download/multios-full-out.txt. The VM keeps running until
 * {@link #stop()}.
 */
final class FullVm {
  private static final String BASE = "https://dl.google.com/android/repository/sys-img/android/";
  private static final long BOOT_LIMIT_MS = 360_000, AFTER_BOOT_MS = 45_000, WEBVIEW_MS = 45_000;

  private final Main main;
  private final VmDisplay display;
  private final File files, vm, tree;
  private final String mosRun, mosRender, mosUnpack;
  private volatile Process proc, logcat;
  private volatile boolean stopping;
  /**
   * The guest's whole log, as a logcat in the VM prints it (its first this many bytes), so it
   * outlives "Stop VM": logd's buffers go with the VM.
   */
  private static final long LIVE_LOG_MAX = 32L << 20;

  FullVm(Main main, VmDisplay display, File files, String libDir) {
    this.main = main;
    this.display = display;
    this.files = files;
    this.vm = new File(files, "vm");
    this.tree = new File(vm, "full");
    this.mosRun = libDir + "/libmosrun.so";
    this.mosRender = libDir + "/libmosrender.so";
    this.mosUnpack = libDir + "/libmosunpack.so";
  }

  boolean running() {
    Process p = proc;
    return p != null && p.isAlive();
  }

  boolean stopping() {
    return stopping;
  }

  void stop() {
    stopping = true;
    Process p = proc;
    if (p != null) p.destroy();
    Process l = logcat;
    if (l != null) l.destroy();
    display.stop();
  }

  /** Stage the tree if needed, boot it, report; returns once the boot report is out (the VM keeps running). */
  void run() throws Exception {
    stopping = false;
    main.line("== Full VM: the whole Android 12 image (docs/M4.md, step 4) ==");
    if (!vm.isDirectory() && !vm.mkdirs()) throw new IOException("cannot create " + vm);
    String[] image = new String(Main.readAsset(main, "image.txt"), StandardCharsets.UTF_8).trim().split("\\s+");
    String zipName = image[0], zipSha1 = image[1];
    File zip = new File(vm, zipName);
    byte[] overlay = Main.readAsset(main, "overlay.tar.gz");
    String stamp = zipSha1 + " " + hex(sha1(overlay)) + " " + hex(sha1(readFile(new File(mosUnpack)))) + "\n";
    File stampFile = new File(tree, ".mos/staged");
    if (!stamp.equals(Main.readText(stampFile))) {
      if (!zip.isFile()) download(zipName, zipSha1, zip);
      main.line("  staging the guest tree (mos-unpack) into " + tree);
      long t0 = SystemClock.elapsedRealtime();
      Main.exec("/system/bin/rm", "-rf", tree.getPath(), tree.getPath() + ".work");
      int st = stream(new ProcessBuilder(mosUnpack, zip.getPath(), tree.getPath()), "    ");
      if (st != 0) throw new IOException("mos-unpack: exit status " + st);
      File ov = new File(vm, "overlay.tar.gz");
      try (OutputStream o = new FileOutputStream(ov)) {
        o.write(overlay);
      }
      Main.exec("/system/bin/tar", "-xzf", ov.getPath(), "-C", tree.getPath());
      ov.delete();
      Main.writeText(stampFile, stamp);
      main.line(String.format(Locale.ROOT, "  [PASS] staged in %.0f s (the zip stays in %s for the next staging)",
          (SystemClock.elapsedRealtime() - t0) / 1000.0, vm));
    } else {
      main.line("  the guest tree is staged already: " + tree);
    }
    if (stopping) return;

    main.line("  booting it with the renderer (mos-run -b -g mos-render)");
    File out = new File(vm, "vm-out.txt");
    ProcessBuilder pb = new ProcessBuilder(mosRun, "-b", "-g", mosRender, "-r", tree.getPath(),
        "/system/bin/init", "second_stage").redirectErrorStream(true).redirectOutput(out);
    long t0 = SystemClock.elapsedRealtime();
    proc = pb.start();
    main.showDisplay();
    display.start(tree.getPath() + "/.mos/display");

    // Progress, from the guest's properties (a process that joins the VM).
    String[][] marks = {
      {"init.svc.servicemanager", "running", "servicemanager"},
      {"init.svc.surfaceflinger", "running", "SurfaceFlinger"},
      {"init.svc.netd", "running", "netd"},
      {"init.svc.zygote", "running", "zygote"},
      {"sys.system_server.start_count", "1", "system_server"},
      {"sys.boot_completed", "1", "sys.boot_completed"},
    };
    boolean[] seen = new boolean[marks.length];
    boolean booted = false;
    while (!stopping && SystemClock.elapsedRealtime() - t0 < BOOT_LIMIT_MS) {
      if (!proc.isAlive()) {
        main.line("  [FAIL] the VM stopped: mos-run exit status " + proc.exitValue());
        break;
      }
      SystemClock.sleep(3000);
      for (int i = 0; i < marks.length; i++) {
        if (seen[i]) continue;
        String v = attach("/system/bin/getprop", marks[i][0]).trim();
        if (v.equals(marks[i][1])) {
          seen[i] = true;
          main.line(String.format(Locale.ROOT, "  [INFO] %s at %.0f s", marks[i][2],
              (SystemClock.elapsedRealtime() - t0) / 1000.0));
          if (marks[i][2].equals("zygote")) startLiveLog();  // logd has run since init
        }
      }
      if (seen[marks.length - 1]) {
        booted = true;
        break;
      }
    }
    if (stopping) return;
    main.line((booted ? "  [PASS] " : "  [FAIL] ") + "sys.boot_completed"
        + (booted ? "" : " (not within " + BOOT_LIMIT_MS / 1000 + " s)"));
    if (booted) SystemClock.sleep(AFTER_BOOT_MS);  // the launcher comes after boot_completed
    if (booted && !stopping) webView();
    report();
  }

  /**
   * A page in WebView: Settings' third-party licenses, which HTMLViewer shows. It takes
   * webview_zygote (zygote's data isolation) and Chromium's sandboxed renderer (its shared
   * memory checks). Then back to the home screen.
   */
  private void webView() throws Exception {
    main.line("  opening a page in WebView (Settings' third-party licenses, shown by HTMLViewer)");
    long t0 = SystemClock.elapsedRealtime();
    attach("/system/bin/am", "start", "-a", "android.settings.LICENSE");
    String focus = "";
    boolean shown = false;
    while (!stopping && !shown && SystemClock.elapsedRealtime() - t0 < WEBVIEW_MS) {
      SystemClock.sleep(2000);
      focus = focus();
      shown = focus.contains("com.android.htmlviewer");
    }
    String how = shown
        ? String.format(Locale.ROOT, "HTMLViewer in front after %.0f s", (SystemClock.elapsedRealtime() - t0) / 1000.0)
        : "HTMLViewer not in front within " + WEBVIEW_MS / 1000 + " s";
    if (shown) {
      // Then the page draws: a renderer that dies takes HTMLViewer with it.
      SystemClock.sleep(8000);
      focus = focus();
      shown = focus.contains("com.android.htmlviewer");
      how += shown ? ", still 8 s later" : ", gone 8 s later";
    }
    if (stopping) {
      main.line("  [INFO] the VM was stopped during the WebView check: no result");
      return;
    }
    main.line((shown ? "  [PASS] " : "  [FAIL] ") + "WebView shows the page (" + how + "; "
        + (focus.isEmpty() ? "no focus" : focus) + ")");
    File png = new File(files, "full-webview.png");
    display.saveLast(png);
    if (png.isFile()) main.line("  " + main.saveFileToDownloads(png, "multios-full-webview.png", "image/png"));
    attach("/system/bin/input", "keyevent", "KEYCODE_HOME");
  }

  private static String clip(String s, int n) {
    return s == null ? "" : s.length() > n ? s.substring(0, n) + "..." : s;
  }

  /** The window manager's mCurrentFocus line ("" if none). */
  private String focus() {
    for (String l : attach("/system/bin/dumpsys", "window", "displays").split("\n")) {
      if (l.contains("mCurrentFocus")) return l.trim();
    }
    return "";
  }

  /**
   * Its standard output, not logcat -f: -f also lowers its own scheduling and writes a file in
   * the VM, and on the phone that log came out empty.
   */
  private void startLiveLog() {
    File live = new File(vm, "live-logcat.txt");
    live.delete();
    try {
      Process p = new ProcessBuilder(mosRun, "-a", "-r", tree.getPath(), "/system/bin/logcat", "-b", "all",
          "-v", "threadtime").redirectError(new File(vm, "logcat-out.txt")).start();
      logcat = p;
      new Thread(() -> {
        byte[] b = new byte[1 << 16];
        long kept = 0;
        try (InputStream in = p.getInputStream(); OutputStream o = new FileOutputStream(live)) {
          for (int n; (n = in.read(b)) > 0; ) {
            if (kept < LIVE_LOG_MAX) {
              o.write(b, 0, n);
              kept += n;
            }
          }
        } catch (IOException ignored) {
        }
      }, "multios-live-log").start();
    } catch (IOException e) {
      main.line("  [INFO] no live log: " + e);
    }
  }

  /** The live log so far into dest; false if there is none. */
  private boolean liveLog(File dest) throws IOException {
    File live = new File(vm, "live-logcat.txt");
    if (!live.isFile()) return false;
    try (InputStream in = new FileInputStream(live); OutputStream o = new FileOutputStream(dest)) {
      Main.copy(in, o);
    }
    return true;
  }

  private void report() throws Exception {
    File log = new File(vm, "logcat.txt");
    if (!liveLog(log) || log.length() == 0) {
      Process l = logcat;
      File said = new File(vm, "logcat-out.txt");
      main.line("  [INFO] the live log is " + (new File(vm, "live-logcat.txt").isFile() ? "empty" : "missing") + "; its logcat "
          + (l == null ? "never started" : l.isAlive() ? "is running" : "exited with status " + l.exitValue())
          + (said.length() > 0 ? ", and said: " + clip(Main.readText(said).trim().replace("\n", " / "), 600)
              : ", and said nothing"));
    }
    if (log.length() == 0 && proc.isAlive()) {
      Process p = new ProcessBuilder(mosRun, "-a", "-r", tree.getPath(), "/system/bin/logcat", "-d", "-b", "all")
          .redirectErrorStream(true).redirectOutput(log).start();
      if (!p.waitFor(60, TimeUnit.SECONDS)) p.destroy();
    }
    String focus = attach("/system/bin/dumpsys", "window", "displays");
    for (String l : focus.split("\n")) {
      if (l.contains("mCurrentFocus") || l.contains("mFocusedApp")) main.line("  [INFO] " + l.trim());
    }
    reportServiceDeaths();
    List<String> picked = new ArrayList<>();
    List<String> stack = new ArrayList<>();  // the first crash of a Java process, whole
    List<String> sqlite = new ArrayList<>();
    if (log.isFile()) {
      String[] keys = {"am_crash", "am_anr", "ANR in", "FATAL", "Fatal signal", "FatalError", "has died",
        " F DEBUG", "Displayed ", "wm_on_resume_called", "boot_progress_", "beginning of crash",
        "wrong protection mask", "WebViewZygoteInit", " E chromium", "WebViewFactory"};
      String stackPid = null;
      try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(log),
          StandardCharsets.UTF_8))) {
        for (String l; (l = r.readLine()) != null; ) {
          String cut = l.length() > 300 ? l.substring(0, 300) : l;
          String[] f = l.trim().split("\\s+", 4);
          if (l.contains(" AndroidRuntime: ") && f.length > 2) {
            if (stackPid == null && l.contains("FATAL EXCEPTION")) stackPid = f[2];
            if (f[2].equals(stackPid) && stack.size() < 40) stack.add(cut);
          }
          if (l.contains(" SQLiteLog: ") && sqlite.size() < 10) sqlite.add(cut);
          for (String k : keys) {
            if (l.contains(k)) {
              picked.add(cut);
              break;
            }
          }
        }
      }
      // A crash loop repeats itself: the first lines say how it began, the last how it stands.
      main.line("  [INFO] the guest's log: " + log.length() + " bytes; " + picked.size() + " lines of note"
          + (picked.size() > 120 ? " (the first 60 and the last 60)" : "") + ":");
      for (int i = 0; i < picked.size(); i++) {
        if (picked.size() > 120 && i == 60) {
          main.line("    ...");
          i = picked.size() - 60;
        }
        main.line("    " + picked.get(i));
      }
      if (!stack.isEmpty()) main.line("  [INFO] the first crash, whole:");
      for (String l : stack) main.line("    " + l);
      if (!sqlite.isEmpty()) main.line("  [INFO] SQLite said:");
      for (String l : sqlite) main.line("    " + l);
      main.line("  " + main.saveFileToDownloads(log, "multios-full-logcat.txt", "text/plain"));
    }
    File png = new File(files, "full-vm.png");
    display.saveLast(png);
    main.line(String.format(Locale.ROOT, "  [INFO] frames shown: %d (%.1f a second); the last one %.1f%% lit (files/full-vm.png)",
        display.frames(), display.fps(), 100 * display.litFraction()));
    if (png.isFile()) main.line("  " + main.saveFileToDownloads(png, "multios-full-vm.png", "image/png"));
    main.line(stopping ? "  the VM is powered off"
        : "  the VM keeps running: use it in the window; \"Stop VM\" powers it off");
    // Now, not only at "Stop VM": the report can be sent while the VM is in use.
    main.line("  " + main.saveOutputToDownloads("multios-full-out.txt"));
  }

  /** The guest's init logs each service that dies: which ones did, how often, and how. */
  private void reportServiceDeaths() throws IOException {
    File kmsg = new File(tree, ".mos/kmsg");
    if (!kmsg.isFile()) return;
    java.util.regex.Pattern died = java.util.regex.Pattern.compile(
        "init: Service '([^']+)' \\(pid \\d+\\) (exited with status [1-9]\\d*|killed by signal \\d+|received signal \\d+)");
    java.util.Map<String, Integer> times = new java.util.LinkedHashMap<>();
    java.util.Map<String, String> how = new java.util.HashMap<>();
    java.util.List<String> traps = new java.util.ArrayList<>();
    try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(kmsg),
        StandardCharsets.UTF_8))) {
      for (String l; (l = r.readLine()) != null; ) {
        int t = l.indexOf("mos-run: pid ");
        if (t >= 0 && traps.size() < 200) traps.add(l.substring(t + 9));
        java.util.regex.Matcher m = died.matcher(l);
        if (!m.find()) continue;
        times.merge(m.group(1), 1, Integer::sum);
        how.put(m.group(1), m.group(2));
      }
    }
    StringBuilder b = new StringBuilder();
    for (java.util.Map.Entry<String, Integer> e : times.entrySet()) {
      b.append(b.length() == 0 ? "" : "; ").append(e.getKey()).append(" x").append(e.getValue())
          .append(" (").append(how.get(e.getKey())).append(")");
    }
    main.line("  [INFO] services that died: " + (b.length() == 0 ? "none" : b));
    // runtime/intercept.c (note_trap): calls a seccomp filter other than the
    // runtime's trapped, first time per process; Chromium's sandbox crashes a
    // process on a call it refuses.
    main.line("  [INFO] calls another seccomp filter trapped (pid, call number, first arguments): "
        + (traps.isEmpty() ? "none" : traps.size()));
    for (String l : traps) main.line("    " + l);
  }

  /** Google's zip, resumable, checked against its SHA-1. */
  private void download(String name, String sha1, File dest) throws Exception {
    File part = new File(vm, name + ".part");
    for (int attempt = 1; ; attempt++) {
      long have = part.length();
      main.line("  downloading " + BASE + name + (have > 0 ? " (resuming at " + have / (1 << 20) + " MB)" : ""));
      HttpURLConnection c = (HttpURLConnection) new URL(BASE + name).openConnection();
      c.setConnectTimeout(30_000);
      c.setReadTimeout(60_000);
      // The zip's own bytes. Android's HTTP client asks for gzip by itself,
      // also with a Range, and dl.google.com then serves the zip gzipped: the
      // range counts in the gzip stream, which the client can't decode from
      // the middle ("ID1ID2"). What's saved so far is the zip's own bytes.
      c.setRequestProperty("Accept-Encoding", "identity");
      if (have > 0) c.setRequestProperty("Range", "bytes=" + have + "-");
      try {
        int code = c.getResponseCode();
        if (code == 200) have = 0;
        else if (code != 206) throw new IOException("HTTP " + code);
        String range = c.getHeaderField("Content-Range");
        if (code == 206 && (range == null || !range.startsWith("bytes " + have + "-"))) {
          part.delete();  // not where we asked: start again
          throw new IOException("the server resumed at " + range);
        }
        long total = have + c.getContentLengthLong();
        try (InputStream in = c.getInputStream(); OutputStream o = new FileOutputStream(part, have > 0)) {
          byte[] buf = new byte[1 << 16];
          long got = have, next = 0;
          for (int n; (n = in.read(buf)) > 0; ) {
            if (stopping) throw new IOException("stopped");
            o.write(buf, 0, n);
            got += n;
            if (got >= next) {
              main.line(String.format(Locale.ROOT, "    %d of %d MB", got >> 20, total >> 20));
              next = got + total / 10;
            }
          }
        }
        break;
      } catch (IOException e) {
        if (stopping || attempt >= 5) throw e;
        main.line("    " + e + "; again in 5 s");
        SystemClock.sleep(5000);
      } finally {
        c.disconnect();
      }
    }
    main.line("  checking its SHA-1");
    String got = hex(sha1(part));
    if (!got.equals(sha1)) {
      part.delete();
      throw new IOException(name + ": SHA-1 " + got + ", expected " + sha1 + " (deleted; try again)");
    }
    if (!part.renameTo(dest)) throw new IOException("cannot rename " + part);
    main.line("  [PASS] downloaded and checked: " + dest);
  }

  /** A process that joins the VM; its output, "" on failure or after 20 s. */
  private String attach(String... cmd) {
    String[] c = new String[cmd.length + 4];
    c[0] = mosRun;
    c[1] = "-a";
    c[2] = "-r";
    c[3] = tree.getPath();
    System.arraycopy(cmd, 0, c, 4, cmd.length);
    try {
      Process p = new ProcessBuilder(c).redirectErrorStream(true).start();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      Thread t = new Thread(() -> {
        try {
          Main.copy(p.getInputStream(), out);
        } catch (IOException ignored) {
        }
      });
      t.start();
      if (!p.waitFor(20, TimeUnit.SECONDS)) {
        p.destroy();
        return "";
      }
      t.join(2000);
      return out.toString("UTF-8");
    } catch (Exception e) {
      return "";
    }
  }

  private int stream(ProcessBuilder pb, String indent) throws Exception {
    Process p = pb.redirectErrorStream(true).start();
    try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
      for (String s; (s = r.readLine()) != null; ) main.line(indent + s);
    }
    return p.waitFor();
  }

  private static byte[] readFile(File f) throws IOException {
    try (InputStream in = new FileInputStream(f)) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      Main.copy(in, out);
      return out.toByteArray();
    }
  }

  private static byte[] sha1(byte[] b) throws Exception {
    return MessageDigest.getInstance("SHA-1").digest(b);
  }

  private static byte[] sha1(File f) throws Exception {
    MessageDigest md = MessageDigest.getInstance("SHA-1");
    try (InputStream in = new FileInputStream(f)) {
      byte[] buf = new byte[1 << 20];
      for (int n; (n = in.read(buf)) > 0; ) md.update(buf, 0, n);
    }
    return md.digest();
  }

  private static String hex(byte[] b) {
    StringBuilder s = new StringBuilder();
    for (byte x : b) s.append(String.format(Locale.ROOT, "%02x", x & 0xff));
    return s.toString();
  }
}
