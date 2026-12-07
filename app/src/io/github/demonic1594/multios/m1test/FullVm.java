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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Runs one VM of the list ({@link Vms}): the full Android 12 image (docs/M4.md, step 4) on the
 * shared tree (mos-run -s, docs/M5.md), with the renderer, its display in the app's window with
 * touch while it is the one shown. Its progress comes from the guest's properties; once it
 * reports sys.boot_completed (or after a time limit) the app takes the guest's log: a summary goes
 * to the output (each line starting with the VM's name), the whole log to
 * Download/multios-vmID-logcat.txt, the renderer's last frame to Download/multios-vmID-screen.png,
 * the output so far to Download/multios-full-out.txt. The VM keeps running until {@link #stop()}.
 */
final class FullVm {
  private static final long BOOT_LIMIT_MS = 360_000, AFTER_BOOT_MS = 45_000;

  private final Main main;
  private final VmDisplay display;
  private final Vms vms;
  private final Vms.Vm vm;
  private final File dir, tree;
  private final String mosRun, mosRender;
  private volatile Process proc, logcat;
  private volatile boolean stopping;
  private volatile String state = "starting";
  /**
   * The guest's whole log, as a logcat in the VM prints it (its first this many bytes), so it
   * outlives "Stop": logd's buffers go with the VM.
   */
  private static final long LIVE_LOG_MAX = 32L << 20;

  FullVm(Main main, VmDisplay display, Vms vms, Vms.Vm vm) {
    this.main = main;
    this.display = display;
    this.vms = vms;
    this.vm = vm;
    this.dir = vm.dir;
    this.tree = vm.root;
    this.mosRun = vms.mosRun;
    this.mosRender = vms.mosRender;
  }

  boolean running() {
    Process p = proc;
    return p != null && p.isAlive();
  }

  boolean stopping() {
    return stopping;
  }

  /** What it is doing, for the list. */
  String state() {
    return state;
  }

  void stop() {
    stopping = true;
    state = "stopping";
    Process p = proc;
    if (p != null) p.destroy();
    Process l = logcat;
    if (l != null) l.destroy();
  }

  private void line(String s) {
    main.line("[" + vm.name + "] " + s);
  }

  private void setState(String s) {
    state = s;
    main.vmsChanged();
  }

  /** Boot it and report; returns once the boot report is out (the VM keeps running). */
  void run() throws Exception {
    stopping = false;
    line("== booting it on the shared tree, with the renderer (mos-run -b -g mos-render -s) ==");
    File out = new File(dir, "vm-out.txt");
    ProcessBuilder pb = new ProcessBuilder(mosRun, "-b", "-g", mosRender, "-s", vms.shared.getPath(),
        "-r", tree.getPath(), "/system/bin/init", "second_stage").redirectErrorStream(true).redirectOutput(out);
    long t0 = SystemClock.elapsedRealtime();
    proc = pb.start();
    setState("booting");
    main.vmStarted(vm);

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
        line("[FAIL] the VM stopped: mos-run exit status " + proc.exitValue());
        break;
      }
      SystemClock.sleep(3000);
      for (int i = 0; i < marks.length; i++) {
        if (seen[i]) continue;
        String v = attach("/system/bin/getprop", marks[i][0]).trim();
        if (v.equals(marks[i][1])) {
          seen[i] = true;
          String at = String.format(Locale.ROOT, "%.0f s", (SystemClock.elapsedRealtime() - t0) / 1000.0);
          line("[INFO] " + marks[i][2] + " at " + at);
          setState("booting: " + marks[i][2] + " at " + at);
          if (marks[i][2].equals("zygote")) startLiveLog();  // logd has run since init
        }
      }
      if (seen[marks.length - 1]) {
        booted = true;
        break;
      }
    }
    if (stopping) return;
    String took = String.format(Locale.ROOT, "%.0f s", (SystemClock.elapsedRealtime() - t0) / 1000.0);
    line((booted ? "[PASS] " : "[FAIL] ") + "sys.boot_completed"
        + (booted ? " at " + took : " (not within " + BOOT_LIMIT_MS / 1000 + " s)"));
    setState(booted ? "running (booted in " + took + ")" : proc.isAlive() ? "running (not booted)" : "stopped");
    if (booted) SystemClock.sleep(AFTER_BOOT_MS);  // the launcher comes after boot_completed
    if (!stopping) report();
  }

  /** Waits for the VM to power off (after {@link #stop()} or by itself). */
  void waitFor() throws InterruptedException {
    Process p = proc;
    if (p != null) p.waitFor();
    Process l = logcat;
    if (l != null) l.destroy();
  }

  private static String clip(String s, int n) {
    return s == null ? "" : s.length() > n ? s.substring(0, n) + "..." : s;
  }

  /**
   * Its standard output, not logcat -f: -f also lowers its own scheduling and writes a file in
   * the VM, and on the phone that log came out empty.
   */
  private void startLiveLog() {
    File live = new File(dir, "live-logcat.txt");
    live.delete();
    try {
      Process p = new ProcessBuilder(mosRun, "-a", "-s", vms.shared.getPath(), "-r", tree.getPath(),
          "/system/bin/logcat", "-b", "all",
          "-v", "threadtime").redirectError(new File(dir, "logcat-out.txt")).start();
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
      line("[INFO] no live log: " + e);
    }
  }

  /** The live log so far into dest; false if there is none. */
  private boolean liveLog(File dest) throws IOException {
    File live = new File(dir, "live-logcat.txt");
    if (!live.isFile()) return false;
    try (InputStream in = new FileInputStream(live); OutputStream o = new FileOutputStream(dest)) {
      Main.copy(in, o);
    }
    return true;
  }

  private void report() throws Exception {
    File log = new File(dir, "logcat.txt");
    if (!liveLog(log) || log.length() == 0) {
      Process l = logcat;
      File said = new File(dir, "logcat-out.txt");
      line("[INFO] the live log is " + (new File(dir, "live-logcat.txt").isFile() ? "empty" : "missing") + "; its logcat "
          + (l == null ? "never started" : l.isAlive() ? "is running" : "exited with status " + l.exitValue())
          + (said.length() > 0 ? ", and said: " + clip(Main.readText(said).trim().replace("\n", " / "), 600)
              : ", and said nothing"));
    }
    if (log.length() == 0 && proc.isAlive()) {
      Process p = new ProcessBuilder(mosRun, "-a", "-s", vms.shared.getPath(), "-r", tree.getPath(),
          "/system/bin/logcat", "-d", "-b", "all")
          .redirectErrorStream(true).redirectOutput(log).start();
      if (!p.waitFor(60, TimeUnit.SECONDS)) p.destroy();
    }
    String focus = attach("/system/bin/dumpsys", "window", "displays");
    for (String l : focus.split("\n")) {
      if (l.contains("mCurrentFocus") || l.contains("mFocusedApp")) line("[INFO] " + l.trim());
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
      line("[INFO] the guest's log: " + log.length() + " bytes; " + picked.size() + " lines of note"
          + (picked.size() > 120 ? " (the first 60 and the last 60)" : "") + ":");
      for (int i = 0; i < picked.size(); i++) {
        if (picked.size() > 120 && i == 60) {
          line("  ...");
          i = picked.size() - 60;
        }
        line("  " + picked.get(i));
      }
      if (!stack.isEmpty()) line("[INFO] the first crash, whole:");
      for (String l : stack) line("  " + l);
      if (!sqlite.isEmpty()) line("[INFO] SQLite said:");
      for (String l : sqlite) line("  " + l);
      line(main.saveFileToDownloads(log, "multios-vm" + vm.id + "-logcat.txt", "text/plain"));
    }
    if (main.shown() == vm) {
      line(String.format(Locale.ROOT, "[INFO] frames the window showed: %d (%.1f a second); the last one %.1f%% lit",
          display.frames(), display.fps(), 100 * display.litFraction()));
    }
    File png = new File(tree, ".mos/screen.png");  // the renderer's, twice a second
    if (png.isFile()) line(main.saveFileToDownloads(png, "multios-vm" + vm.id + "-screen.png", "image/png"));
    line(stopping ? "the VM is powered off"
        : "the VM keeps running: \"Show\" puts it in the window; \"Stop\" powers it off");
    // Now, not only at "Stop": the report can be sent while the VM is in use.
    line(main.saveOutputToDownloads("multios-full-out.txt"));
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
    line("[INFO] services that died: " + (b.length() == 0 ? "none" : b));
    // runtime/intercept.c (note_trap): calls a seccomp filter other than the
    // runtime's trapped, first time per process; Chromium's sandbox crashes a
    // process on a call it refuses.
    line("[INFO] calls another seccomp filter trapped (pid, call number, first arguments): "
        + (traps.isEmpty() ? "none" : traps.size()));
    for (String l : traps) line("  " + l);
  }

  /** A process that joins the VM; its output, "" on failure or after 20 s. */
  private String attach(String... cmd) {
    String[] c = new String[cmd.length + 6];
    c[0] = mosRun;
    c[1] = "-a";
    c[2] = "-s";
    c[3] = vms.shared.getPath();
    c[4] = "-r";
    c[5] = tree.getPath();
    System.arraycopy(cmd, 0, c, 6, cmd.length);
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

}
