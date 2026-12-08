package io.github.demonic1594.multios.m1test;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentValues;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.util.Log;
import android.view.View;
import android.view.ViewGroup;
import android.widget.Button;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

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
import java.util.Locale;

/**
 * Runs the milestone tests from inside an ordinary app: M1, the loader
 * (tests/m1.sh), then M2, binder between guest processes (tests/m2.sh), then
 * M2b, the guest's own init booting (tests/m2b.sh), without and then with the
 * VM's renderer (M3: gfxstream on the phone's GPU). With the renderer the
 * guest's SurfaceFlinger and boot animation start, and the app shows the VM's
 * display in its window ({@link VmDisplay}) while m2b.sh holds the VM up.
 *
 * <p>The only files the app executes are mos-run and mos-render, shipped as
 * lib/ABI/libmosrun.so and libmosrender.so and unpacked by Android into the
 * read-only native library dir. The guest
 * tree (and mos-bindertest, a guest program) goes into the app's private
 * files: an app targeting SDK 29+ may map those executable but not execve
 * them, which is all our loader needs.
 *
 * <p>Output goes to the screen, logcat (tag MultiOS), files/test-out.txt (read
 * by CI through run-as, with files/test-done holding the exit status: 0 if
 * every test passed) and Download/multios-app-out.txt (the full VM's to
 * Download/multios-full-out.txt). The last frame the
 * window drew goes to files/display.png.
 *
 * <p>The tests run after each install or update (or when the last run didn't
 * finish), and again with "Run tests". "VMs" shows the VM list ({@link Vms}):
 * VMs of the whole Android 12 image, fetched from Google and staged on the phone
 * the first time, on one shared tree; each can be started, stopped, shown in the
 * window, renamed, reset or deleted, and several run at once ({@link FullVm}).
 */
public class Main extends Activity {
  private static final String TAG = "MultiOS";

  /** Seconds m2b.sh keeps the VM up for the window, once frames come. */
  private static final String DISPLAY_HOLD = "15";

  private TextView text;
  private ScrollView scroll;
  private VmDisplay display;
  private final StringBuilder output = new StringBuilder();
  private volatile boolean running;
  private Vms vms;
  private LinearLayout vmPanel;
  private ScrollView vmScroll;
  private volatile Vms.Vm shown;  // the VM in the window

  @Override
  protected void onCreate(Bundle state) {
    super.onCreate(state);
    LinearLayout root = new LinearLayout(this);
    root.setOrientation(LinearLayout.VERTICAL);
    root.setFitsSystemWindows(true);

    LinearLayout buttons = new LinearLayout(this);
    Button again = new Button(this);
    again.setText("Run tests");
    again.setOnClickListener(v -> {
      if (vms.anyRunning()) line("(stop the VMs first: the tests need the window and the memory)");
      else start();
    });
    Button share = new Button(this);
    share.setText("Share");
    share.setOnClickListener(v -> share());
    Button list = new Button(this);
    list.setText("VMs");
    list.setOnClickListener(v -> vmScroll.setVisibility(vmScroll.getVisibility() == View.VISIBLE ? View.GONE : View.VISIBLE));
    buttons.addView(again);
    buttons.addView(share);
    buttons.addView(list);

    text = new TextView(this);
    text.setTypeface(Typeface.MONOSPACE);
    text.setTextSize(11);
    text.setTextIsSelectable(true);
    int pad = (int) (8 * getResources().getDisplayMetrics().density);
    text.setPadding(pad, pad, pad, pad);
    scroll = new ScrollView(this);
    scroll.addView(text);

    display = new VmDisplay(this);
    display.setVisibility(View.GONE);  // until a VM with a renderer boots

    vmPanel = new LinearLayout(this);
    vmPanel.setOrientation(LinearLayout.VERTICAL);
    vmPanel.setPadding(pad, 0, pad, 0);
    vmScroll = new ScrollView(this);
    vmScroll.addView(vmPanel);

    root.addView(buttons);
    root.addView(vmScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT));
    root.addView(display, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
    root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
    setContentView(root);
    vms = new Vms(this, getFilesDir(), getApplicationInfo().nativeLibraryDir);
    buildVmPanel();
    if (testsDue()) {
      start();
    } else {
      line("The tests ran after this install (Download/multios-app-out.txt); \"Run tests\" runs them again.");
      line("VMs: \"New VM\" makes one (the first time the app fetches and stages the image); \"Start\" boots it.");
    }
  }

  @Override
  protected void onDestroy() {
    vms.stop();
    for (Vms.Vm v : vms.list()) {
      FullVm r = v.runner;
      if (r != null) r.stop();
    }
    display.stop();
    super.onDestroy();
  }

  /** After an install or update, or when the last run didn't finish. */
  private boolean testsDue() {
    try {
      PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
      File work = new File(getFilesDir(), "work");
      return !new File(getFilesDir(), "test-done").isFile()
          || !(pi.versionName + "/" + pi.lastUpdateTime).equals(readText(new File(work, "stamp")));
    } catch (Exception e) {
      return true;
    }
  }

  // ---- the VM list ----

  /** A VM's state changed: the list shows it. */
  void vmsChanged() {
    runOnUiThread(this::buildVmPanel);
  }

  Vms.Vm shown() {
    return shown;
  }

  /** A VM began to boot: the window shows it unless it shows another that runs. */
  void vmStarted(Vms.Vm vm) {
    Vms.Vm s = shown;
    if (s == null || s.runner == null) show(vm);
    vmsChanged();
  }

  private void show(Vms.Vm vm) {
    shown = vm;
    runOnUiThread(() -> display.setVisibility(View.VISIBLE));
    display.start(new File(vm.root, ".mos/display").getPath());
    vmsChanged();
  }

  private void buildVmPanel() {
    vmPanel.removeAllViews();
    Button add = smallButton("New VM", true, v -> background("making a VM", () -> {
      Vms.Vm vm = vms.create();
      line("(" + vm.name + " made: " + vm.root + ")");
    }));
    vmPanel.addView(add);
    for (Vms.Vm vm : vms.list()) {
      FullVm r = vm.runner;
      boolean active = r != null, free = !active && vm.busy == null;
      String what = vm.busy != null ? vm.busy : active ? r.state() : "stopped";
      TextView t = new TextView(this);
      Profile prof = vm.profile;
      t.setText(vm.name + (prof != null ? " (" + prof.summary() + ")" : "") + ": " + what
          + (shown == vm && active ? ", in the window" : ""));
      t.setTypeface(Typeface.DEFAULT_BOLD);
      LinearLayout row = new LinearLayout(this);
      row.addView(smallButton(active ? "Stop" : "Start", vm.busy == null && !(active && r.stopping()), v -> {
        if (active) stopVm(vm);
        else startVm(vm);
      }));
      row.addView(smallButton("Show", active && shown != vm, v -> new Thread(() -> show(vm)).start()));
      row.addView(smallButton("Rename", true, v -> rename(vm)));
      row.addView(smallButton("Profile", true, v -> profile(vm)));
      row.addView(smallButton("Reset", free, v -> confirm("Reset " + vm.name + "?",
          "Its data goes; it boots as a new device would.", () -> background("resetting " + vm.name, () -> {
            vms.reset(vm);
            line("(" + vm.name + " reset)");
          }))));
      row.addView(smallButton("Delete", free, v -> confirm("Delete " + vm.name + "?",
          "The VM and its data go.", () -> background("deleting " + vm.name, () -> {
            vms.delete(vm);
            line("(" + vm.name + " deleted)");
          }))));
      HorizontalScrollView h = new HorizontalScrollView(this);
      h.addView(row);
      vmPanel.addView(t);
      vmPanel.addView(h);
    }
  }

  private Button smallButton(String label, boolean enabled, View.OnClickListener l) {
    Button b = new Button(this);
    b.setText(label);
    b.setAllCaps(false);
    b.setMinWidth(0);
    b.setMinimumWidth(0);
    b.setEnabled(enabled);
    b.setOnClickListener(l);
    return b;
  }

  private void startVm(Vms.Vm vm) {
    if (running) {
      line("(the tests are still running: start a VM once they are done)");
      return;
    }
    FullVm r = new FullVm(this, display, vms, vm);
    vm.runner = r;
    vmsChanged();
    new Thread(() -> {
      try {
        vms.stage();
        if (!r.stopping()) r.run();
        r.waitFor();
      } catch (Throwable t) {
        line("[" + vm.name + "] ERROR: " + t);
        Log.e(TAG, vm.name + " failed", t);
        r.stop();
      } finally {
        vm.runner = null;
        line("[" + vm.name + "] powered off");
        if (shown == vm) {
          shown = null;
          display.stop();
          for (Vms.Vm o : vms.list()) {
            if (o.runner != null) {
              show(o);
              break;
            }
          }
        }
        vmsChanged();
      }
    }, "multios-vm-" + vm.id).start();
  }

  private void stopVm(Vms.Vm vm) {
    FullVm r = vm.runner;
    if (r == null) return;
    line("(" + vm.name + ": powering it off)");
    r.stop();
    vmsChanged();
  }

  private void rename(Vms.Vm vm) {
    EditText e = new EditText(this);
    e.setText(vm.name);
    e.setSingleLine();
    new AlertDialog.Builder(this).setTitle("Rename " + vm.name).setView(e)
        .setPositiveButton("Rename", (d, w) -> {
          String n = e.getText().toString().trim().replaceAll("\\s+", " ");
          if (n.isEmpty()) return;
          try {
            vms.rename(vm, n);
          } catch (IOException x) {
            line("(could not rename it: " + x + ")");
          }
          buildVmPanel();
        })
        .setNegativeButton("Cancel", null).show();
  }

  /** The device it says it is: its fields, and a new one from its next start (docs/M5.md, step 2). */
  private void profile(Vms.Vm vm) {
    Profile p = vm.profile;
    boolean free = !vm.running() && vm.busy == null;
    String note = free ? "A new one takes effect from its next start; its apps and data stay (Reset as well for a new device's)."
        : "Stop it to give it a new one.";
    AlertDialog.Builder b = new AlertDialog.Builder(this).setTitle(vm.name + ": " + (p != null ? p.summary() : "no profile"))
        .setMessage((p != null ? p.describe() + "\n\n" : "") + note).setNegativeButton("Close", null);
    if (free) {
      b.setPositiveButton("New random", (d, w) -> newProfile(vm, Profile.make(null)));
      b.setNeutralButton("Choose phone", (d, w) -> {
        String[] labels = new String[Profile.DEVICES.length];
        for (int i = 0; i < labels.length; i++) labels[i] = Profile.DEVICES[i].label;
        new AlertDialog.Builder(this).setTitle(vm.name + " says it is a")
            .setItems(labels, (d2, i) -> newProfile(vm, Profile.make(Profile.DEVICES[i])))
            .setNegativeButton("Cancel", null).show();
      });
    }
    b.show();
  }

  private void newProfile(Vms.Vm vm, Profile p) {
    try {
      vms.setProfile(vm, p);
      line("(" + vm.name + " is a " + p.summary() + " from its next start: serial " + p.get("serial") + ")");
    } catch (IOException x) {
      line("(could not change its profile: " + x.getMessage() + ")");
    }
    buildVmPanel();
  }

  private void confirm(String title, String message, Runnable yes) {
    new AlertDialog.Builder(this).setTitle(title).setMessage(message)
        .setPositiveButton("Yes", (d, w) -> yes.run()).setNegativeButton("Cancel", null).show();
  }

  private interface Job {
    void run() throws Exception;
  }

  /** A job on the VMs' files, off the UI thread; the list shows the result. */
  private void background(String what, Job job) {
    if (running) {
      line("(the tests are still running: " + what + " once they are done)");
      return;
    }
    vmsChanged();
    new Thread(() -> {
      try {
        job.run();
      } catch (Throwable t) {
        line("ERROR " + what + ": " + t);
        Log.e(TAG, what, t);
      } finally {
        vmsChanged();
      }
    }, "multios-vms").start();
  }

  private void start() {
    if (running) return;
    running = true;
    synchronized (output) {
      output.setLength(0);
    }
    text.setText("");
    new Thread(() -> {
      try {
        runTest();
      } catch (Throwable t) {
        line("ERROR: " + t);
        Log.e(TAG, "test failed", t);
      } finally {
        running = false;
      }
    }, "multios-test").start();
  }

  void line(String s) {
    Log.i(TAG, s);
    synchronized (output) {
      output.append(s).append('\n');
    }
    runOnUiThread(() -> {
      text.append(s + "\n");
      scroll.post(() -> scroll.fullScroll(View.FOCUS_DOWN));
    });
  }

  private void runTest() throws Exception {
    File files = getFilesDir();
    File work = new File(files, "work");
    File guest = new File(work, "guest");
    File bindertest = new File(work, "mos-bindertest");
    File done = new File(files, "test-done");
    done.delete();

    PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
    String mosRun = getApplicationInfo().nativeLibraryDir + "/libmosrun.so";
    String mosRender = getApplicationInfo().nativeLibraryDir + "/libmosrender.so";
    line("== App ==");
    line("  " + getPackageName() + " " + pi.versionName + ", targetSdk "
        + getApplicationInfo().targetSdkVersion + ", ABI " + Build.SUPPORTED_ABIS[0]);
    line("  mos-run " + mosRun);
    line("  " + cpuFeatures());

    // Unpack the guest tree once per install or update.
    String stamp = pi.versionName + "/" + pi.lastUpdateTime;
    File stampFile = new File(work, "stamp");
    if (!stamp.equals(readText(stampFile))) {
      line("  unpacking the guest tree into " + guest);
      exec("/system/bin/rm", "-rf", work.getPath());
      if (!guest.mkdirs()) throw new IOException("cannot create " + guest);
      File tgz = new File(work, "guest.tar.gz");
      copyAsset("guest.tar.gz", tgz);
      copyAsset("m1.sh", new File(work, "m1.sh"));
      copyAsset("m2.sh", new File(work, "m2.sh"));
      copyAsset("m2b.sh", new File(work, "m2b.sh"));
      copyAsset("m5.sh", new File(work, "m5.sh"));
      copyAsset("mos-bindertest", bindertest);
      exec("/system/bin/tar", "-xzf", tgz.getPath(), "-C", guest.getPath());
      tgz.delete();
      writeText(stampFile, stamp);
    }

    int status = 0;
    // {title, MOS_RENDER or "", script, arguments...}
    String[][] tests = {
      {"m1.sh", "", "m1.sh", mosRun, guest.getPath()},
      {"m2.sh", "", "m2.sh", mosRun, guest.getPath(), bindertest.getPath()},
      {"m2b.sh", "", "m2b.sh", mosRun, guest.getPath(), bindertest.getPath()},
      {"m2b.sh with the renderer (mos-render)", mosRender, "m2b.sh", mosRun, guest.getPath(),
        bindertest.getPath()},
      {"m5.sh", "", "m5.sh", mosRun, guest.getPath(), bindertest.getPath()},
    };
    for (String[] t : tests) {
      String[] cmd = new String[t.length - 1];
      cmd[0] = "/system/bin/sh";
      cmd[1] = new File(work, t[2]).getPath();
      System.arraycopy(t, 3, cmd, 2, t.length - 3);
      line("");
      line("#### " + t[0]);
      ProcessBuilder pb = new ProcessBuilder(cmd).directory(work).redirectErrorStream(true);
      boolean shown = !t[1].isEmpty();
      if (shown) {
        pb.environment().put("MOS_RENDER", t[1]);
        pb.environment().put("MOS_DISPLAY_HOLD", DISPLAY_HOLD);
        runOnUiThread(() -> display.setVisibility(View.VISIBLE));
        display.start(guest.getPath() + "/.mos/display");
      }
      Process p = pb.start();
      try (BufferedReader r = new BufferedReader(
          new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
        for (String s; (s = r.readLine()) != null; ) line(s);
      }
      int st = p.waitFor();
      if (shown) {
        display.stop();
        long n = display.frames();
        double lit = display.litFraction(), most = display.brightestFraction();
        if (n > 0 && most > 0) {
          line(String.format(Locale.ROOT, "  [PASS] the app's window drew the VM's frames: %d, %.1f a second;"
              + " the last one %.1f%% lit, the brightest %.1f%% (files/display.png: the last)", n, display.fps(),
              100 * lit, 100 * most));
        } else {
          line("  [FAIL] the app's window drew the VM's frames: " + n + " drawn, "
              + (n > 0 ? "all black" : "none") + " (" + display.status() + ")");
          if (st == 0) st = 1;
        }
        display.saveLast(new File(files, "display.png"));
        line("  [INFO] touches the app's window sent to the VM's touchscreen: " + display.touches());
      }
      line("(" + t[0] + " exit status " + st + ")");
      if (status == 0) status = st;
    }

    String all;
    synchronized (output) {
      all = output.toString();
    }
    writeText(new File(files, "test-out.txt"), all);
    line(saveToDownloads(all));
    writeText(done, Integer.toString(status));
  }

  /** Run a helper program; throw with its output if it fails. */
  static void exec(String... cmd) throws Exception {
    Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    copy(p.getInputStream(), out);
    int status = p.waitFor();
    if (status != 0) {
      throw new IOException(String.join(" ", cmd) + ": exit status " + status + ": "
          + out.toString("UTF-8").trim());
    }
  }

  private String saveToDownloads(String s) {
    return saveToDownloads(s, "multios-app-out.txt");
  }

  /** The output so far, to Download (name); a line saying how it went. */
  String saveOutputToDownloads(String name) {
    String all;
    synchronized (output) {
      all = output.toString();
    }
    return saveToDownloads(all, name);
  }

  private String saveToDownloads(String s, String name) {
    try {
      ContentValues v = new ContentValues();
      v.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
      v.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
      v.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
      Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
      if (uri == null) return "(could not save a copy to Download)";
      try (OutputStream o = getContentResolver().openOutputStream(uri)) {
        o.write(s.getBytes(StandardCharsets.UTF_8));
      }
      return "(a copy is in Download/, named " + name + " or similar)";
    } catch (Exception e) {
      return "(could not save a copy to Download: " + e + ")";
    }
  }

  /**
   * The phone's branch protection (BTI) and memory tagging (MTE), from our own aux vector
   * (AT_HWCAP2): the VM's processes see neither (runtime/loader.c).
   */
  static String cpuFeatures() {
    try (InputStream in = new FileInputStream("/proc/self/auxv")) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      copy(in, out);
      java.nio.ByteBuffer b = java.nio.ByteBuffer.wrap(out.toByteArray()).order(java.nio.ByteOrder.LITTLE_ENDIAN);
      while (b.remaining() >= 16) {
        long type = b.getLong(), val = b.getLong();
        if (type == 26 /* AT_HWCAP2 */) {
          return String.format(Locale.ROOT, "CPU: branch protection (BTI) %s, memory tagging (MTE) %s; the VM sees neither",
              (val & (1L << 17)) != 0 ? "yes" : "no", (val & (1L << 18)) != 0 ? "yes" : "no");
        }
        if (type == 0) break;
      }
      return "CPU: no AT_HWCAP2";
    } catch (IOException e) {
      return "CPU: " + e;
    }
  }

  /** A file of ours copied to Download (name, MIME type); a line saying how it went. */
  String saveFileToDownloads(File f, String name, String mime) {
    try {
      ContentValues v = new ContentValues();
      v.put(MediaStore.MediaColumns.DISPLAY_NAME, name);
      v.put(MediaStore.MediaColumns.MIME_TYPE, mime);
      v.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
      Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
      if (uri == null) return "(could not save " + name + " to Download)";
      try (OutputStream o = getContentResolver().openOutputStream(uri); InputStream in = new FileInputStream(f)) {
        copy(in, o);
      }
      return "(" + name + " is in Download/)";
    } catch (Exception e) {
      return "(could not save " + name + " to Download: " + e + ")";
    }
  }

  static byte[] readAsset(android.content.Context c, String name) throws IOException {
    try (InputStream in = c.getAssets().open(name)) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      copy(in, out);
      return out.toByteArray();
    }
  }

  private void share() {
    String s;
    synchronized (output) {
      s = output.toString();
    }
    Intent send = new Intent(Intent.ACTION_SEND)
        .setType("text/plain")
        .putExtra(Intent.EXTRA_SUBJECT, "MultiOS app test")
        .putExtra(Intent.EXTRA_TEXT, s);
    startActivity(Intent.createChooser(send, "Share the result"));
  }

  private void copyAsset(String name, File to) throws IOException {
    try (InputStream in = getAssets().open(name); OutputStream out = new FileOutputStream(to)) {
      copy(in, out);
    }
  }

  static void copy(InputStream in, OutputStream out) throws IOException {
    byte[] buf = new byte[1 << 16];
    for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
  }

  static String readText(File f) {
    try (InputStream in = new FileInputStream(f)) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      copy(in, out);
      return out.toString("UTF-8");
    } catch (IOException e) {
      return null;
    }
  }

  static void writeText(File f, String s) throws IOException {
    try (OutputStream out = new FileOutputStream(f)) {
      out.write(s.getBytes(StandardCharsets.UTF_8));
    }
  }
}
