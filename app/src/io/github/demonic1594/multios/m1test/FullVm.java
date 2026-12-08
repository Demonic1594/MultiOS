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
    Profile prof = vm.profile;
    if (prof != null) {  // where the guest reads it: docs/M5.md, step 2
      prof.apply(tree);
      line("[INFO] it says it is a " + prof.summary() + " (model " + prof.get("model") + ", serial "
          + prof.get("serial") + ", GPU " + prof.get("gl_vendor") + " " + prof.get("gl_renderer") + ")");
    }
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
          if (i == 0) Profile.hide(tree);  // init read the props before it started any service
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
    if (booted) nameDevice();
    if (booted) SystemClock.sleep(AFTER_BOOT_MS);  // the launcher comes after boot_completed
    if (!stopping) report();
  }

  /**
   * Settings' "Device name" is the model the guest had at its first boot (Profile.stockName): make
   * it this profile's, unless the user gave it a name of their own.
   */
  private void nameDevice() {
    Profile p = vm.profile;
    if (p == null) return;
    String name = attach("/system/bin/settings", "get", "global", "device_name").trim();
    if (name.equals(p.get("model")) || !Profile.stockName(name, vms.shared)) return;
    attach("/system/bin/settings", "put", "global", "device_name", p.get("model"));
    line("[INFO] its device name was \"" + name + "\" (an earlier model's); now \"" + p.get("model") + "\"");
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
    reportIdentity();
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
    Vms.Vm shown = main.shown();
    if (shown == vm) {
      line(String.format(Locale.ROOT, "[INFO] frames the window showed: %d (%.1f a second); the last one %.1f%% lit",
          display.frames(), display.fps(), 100 * display.litFraction()));
    } else {
      line("[INFO] the window shows " + (shown == null ? "no VM" : shown.name) + " now, not this one");
    }
    reportMemory();
    File png = new File(tree, ".mos/screen.png");  // the renderer's: twice a second, and the frame a still screen holds
    if (png.isFile()) line(main.saveFileToDownloads(png, "multios-vm" + vm.id + "-screen.png", "image/png"));
    line(stopping ? "the VM is powered off"
        : "the VM keeps running: \"Show\" puts it in the window; \"Stop\" powers it off");
    // Now, not only at "Stop": the report can be sent while the VM is in use.
    line(main.saveOutputToDownloads("multios-full-out.txt"));
  }

  /**
   * The VM's memory: its processes (mos-run's, from the VM's init up: init, the renderer and the
   * rest) and their PSS, which shares the pages two VMs both map (the shared tree's) between them;
   * RSS for a process whose PSS can't be read. And what the phone has left.
   */
  private void reportMemory() {
    int init = 0;
    try (FileInputStream in = new FileInputStream(new File(tree, ".mos/vmstate"))) {
      byte[] b = new byte[32];  // struct vmstate (runtime/owner.c): init_pid at 28, little-endian
      if (in.read(b) == 32) init = (b[28] & 0xff) | (b[29] & 0xff) << 8 | (b[30] & 0xff) << 16 | (b[31] & 0xff) << 24;
    } catch (IOException e) {
      // none: said below
    }
    if (init <= 0) {
      line("[INFO] memory: the VM's init is unknown (.mos/vmstate)");
      return;
    }
    java.util.Map<Integer, List<Integer>> kids = new java.util.HashMap<>();
    int top = init;
    File[] procs = new File("/proc").listFiles();
    for (File f : procs == null ? new File[0] : procs) {
      int pid;
      try {
        pid = Integer.parseInt(f.getName());
      } catch (NumberFormatException e) {
        continue;
      }
      int pp = ppid(pid);
      if (pp > 0) kids.computeIfAbsent(pp, k -> new ArrayList<>()).add(pid);
      if (pid == init && pp > 0 && pp != android.os.Process.myPid()) top = pp;  // mos-run
    }
    long pss = 0, rss = 0;
    int n = 0, byRss = 0;
    java.util.ArrayDeque<Integer> todo = new java.util.ArrayDeque<>();
    todo.add(top);
    while (!todo.isEmpty()) {
      int pid = todo.poll();
      List<Integer> k = kids.get(pid);
      if (k != null) todo.addAll(k);
      long kb = statusKb("/proc/" + pid + "/smaps_rollup", "Pss:");
      if (kb < 0) {
        kb = statusKb("/proc/" + pid + "/status", "VmRSS:");
        if (kb < 0) continue;  // gone
        byRss++;
        rss += kb;
      } else {
        pss += kb;
      }
      n++;
    }
    long avail = statusKb("/proc/meminfo", "MemAvailable:"), total = statusKb("/proc/meminfo", "MemTotal:");
    line(String.format(Locale.ROOT, "[INFO] memory: %d processes, %d MB (PSS%s); the phone has %d MB of %d MB available",
        n, (pss + rss) >> 10, byRss > 0 ? "; RSS for " + byRss + " of them" : "", avail >> 10, total >> 10));
    reportChildLimit();
  }

  /**
   * Android (12L and later) kills an app's child processes past 32 for all apps together, and
   * those that use much CPU in the background: each of the VM's processes is one. Developer
   * options' "Disable child process restrictions" turns that off (docs/DESIGN.md, "Process
   * killer"); it is the feature flag settings_enable_monitor_phantom_procs, which Settings.Global
   * or the flag's override property hold.
   */
  private void reportChildLimit() {
    String flag = "settings_enable_monitor_phantom_procs", v = null, from = null;
    try {
      v = android.provider.Settings.Global.getString(main.getContentResolver(), flag);
      from = "Settings.Global";
    } catch (RuntimeException e) {
      // an app may not read it (targetSdk 31 and later): the property, then
    }
    if (v == null || v.isEmpty()) {
      try {
        Process p = new ProcessBuilder("/system/bin/getprop", "persist.sys.fflag.override." + flag)
            .redirectErrorStream(true).start();
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        Main.copy(p.getInputStream(), o);
        p.waitFor(5, TimeUnit.SECONDS);
        v = o.toString("UTF-8").trim();
        from = "persist.sys.fflag.override." + flag;
      } catch (Exception e) {
        v = null;
      }
    }
    String state = "false".equals(v) ? "off: \"Disable child process restrictions\" is on (" + from + " " + v + ")"
        : "true".equals(v) ? "on (" + from + " " + v + "): Android may kill the VM's processes; turn on Developer options, \"Disable child process restrictions\""
        : "on unless \"Disable child process restrictions\" (Developer options) is (" + flag + " unset or unreadable)";
    line("[INFO] Android's limit on an app's child processes: " + state);
  }

  /** A process's parent, from /proc/PID/stat (after the name, which may hold anything); 0 if gone. */
  private static int ppid(int pid) {
    try {
      String st = Main.readText(new File("/proc/" + pid + "/stat"));  // null if gone
      String[] f = st.substring(st.lastIndexOf(')') + 2).split(" ", 3);
      return Integer.parseInt(f[1]);
    } catch (RuntimeException e) {
      return 0;
    }
  }

  /** The kB of the line starting KEY in a /proc file like status or meminfo; -1 if none. */
  private static long statusKb(String path, String key) {
    try (BufferedReader r = new BufferedReader(new InputStreamReader(new FileInputStream(path),
        StandardCharsets.UTF_8))) {
      for (String l; (l = r.readLine()) != null; ) {
        if (l.startsWith(key)) return Long.parseLong(l.substring(key.length()).trim().split("\\s+")[0]);
      }
    } catch (IOException | RuntimeException e) {
      // unreadable or gone
    }
    return -1;
  }

  /** What the guest says it is, against its profile: the props apps read, the GPU's name. */
  private void reportIdentity() {
    Profile p = vm.profile;
    if (p == null) return;
    String[][] want = {
      {"ro.product.model", p.get("model")}, {"ro.product.brand", p.get("brand")},
      {"ro.product.manufacturer", p.get("manufacturer")}, {"ro.product.device", p.get("device")},
      {"ro.product.name", p.get("name")}, {"ro.serialno", p.get("serial")},
      {"ro.build.fingerprint", p.get("fingerprint")},
    };
    List<String> off = new ArrayList<>();
    for (String[] kv : want) {
      String got = attach("/system/bin/getprop", kv[0]).trim();
      if (!got.equals(kv[1])) off.add(kv[0] + " is \"" + got + "\", not \"" + kv[1] + "\"");
    }
    String gles = "";
    for (String l : attach("/system/bin/dumpsys", "SurfaceFlinger").split("\n")) {
      if (l.trim().startsWith("GLES:")) gles = l.trim();
    }
    if (!gles.startsWith("GLES: " + p.get("gl_vendor") + ", " + p.get("gl_renderer") + ",")) {
      off.add("SurfaceFlinger's " + (gles.isEmpty() ? "GLES line is missing" : "\"" + clip(gles, 120) + "\""));
    }
    // The IMEI as the framework has it from the modem (TelephonyManager.getDeviceId's call: the
    // phone service's iphonesubinfo, method 1 in Android 12; root may ask).
    String imei = Profile.parcelString(
        attach("/system/bin/service", "call", "iphonesubinfo", "1", "s16", "com.android.shell"));
    if (!imei.equals(p.get("imei"))) off.add("its IMEI is \"" + imei + "\", not \"" + p.get("imei") + "\"");
    String name = attach("/system/bin/settings", "get", "global", "device_name").trim();
    line((off.isEmpty() ? "[PASS] " : "[FAIL] ") + "it is the device its profile says: " + p.summary() + ", serial "
        + p.get("serial") + ", IMEI " + p.get("imei") + ", GPU " + p.get("gl_renderer")
        + (off.isEmpty() ? "" : "; but " + String.join("; ", off)));
    line("[INFO] its device name (Settings): " + name);
    line("[INFO] its Android ID: " + attach("/system/bin/settings", "get", "secure", "android_id").trim());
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
