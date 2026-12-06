package io.github.demonic1594.multios.m1test;

import android.app.Activity;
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

/**
 * Runs the milestone tests from inside an ordinary app: M1, the loader
 * (tests/m1.sh), then M2, binder between guest processes (tests/m2.sh), then
 * M2b, the guest's own init booting (tests/m2b.sh).
 *
 * <p>The only file the app executes is mos-run, shipped as lib/ABI/libmosrun.so
 * and unpacked by Android into the read-only native library dir. The guest
 * tree (and mos-bindertest, a guest program) goes into the app's private
 * files: an app targeting SDK 29+ may map those executable but not execve
 * them, which is all our loader needs.
 *
 * <p>Output goes to the screen, logcat (tag MultiOS), files/test-out.txt (read
 * by CI through run-as, with files/test-done holding the exit status: 0 if
 * every test passed) and Download/multios-app-out.txt.
 */
public class Main extends Activity {
  private static final String TAG = "MultiOS";

  private TextView text;
  private ScrollView scroll;
  private final StringBuilder output = new StringBuilder();
  private volatile boolean running;

  @Override
  protected void onCreate(Bundle state) {
    super.onCreate(state);
    LinearLayout root = new LinearLayout(this);
    root.setOrientation(LinearLayout.VERTICAL);
    root.setFitsSystemWindows(true);

    LinearLayout buttons = new LinearLayout(this);
    Button again = new Button(this);
    again.setText("Run again");
    again.setOnClickListener(v -> start());
    Button share = new Button(this);
    share.setText("Share");
    share.setOnClickListener(v -> share());
    buttons.addView(again);
    buttons.addView(share);

    text = new TextView(this);
    text.setTypeface(Typeface.MONOSPACE);
    text.setTextSize(11);
    text.setTextIsSelectable(true);
    int pad = (int) (8 * getResources().getDisplayMetrics().density);
    text.setPadding(pad, pad, pad, pad);
    scroll = new ScrollView(this);
    scroll.addView(text);

    root.addView(buttons);
    root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
    setContentView(root);
    start();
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

  private void line(String s) {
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
    line("== App ==");
    line("  " + getPackageName() + " " + pi.versionName + ", targetSdk "
        + getApplicationInfo().targetSdkVersion + ", ABI " + Build.SUPPORTED_ABIS[0]);
    line("  mos-run " + mosRun);
    check32(getApplicationInfo().nativeLibraryDir + "/libmos32.so");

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
      copyAsset("mos-bindertest", bindertest);
      exec("/system/bin/tar", "-xzf", tgz.getPath(), "-C", guest.getPath());
      tgz.delete();
      writeText(stampFile, stamp);
    }

    int status = 0;
    String[][] tests = {
      {"m1.sh", mosRun, guest.getPath()},
      {"m2.sh", mosRun, guest.getPath(), bindertest.getPath()},
      {"m2b.sh", mosRun, guest.getPath(), bindertest.getPath()},
    };
    for (String[] t : tests) {
      String[] cmd = new String[t.length + 1];
      cmd[0] = "/system/bin/sh";
      cmd[1] = new File(work, t[0]).getPath();
      System.arraycopy(t, 1, cmd, 2, t.length - 1);
      line("");
      line("#### " + t[0]);
      Process p = new ProcessBuilder(cmd).directory(work).redirectErrorStream(true).start();
      try (BufferedReader r = new BufferedReader(
          new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
        for (String s; (s = r.readLine()) != null; ) line(s);
      }
      int st = p.waitFor();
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

  /**
   * Whether the device runs 32-bit programs: what Android says, then a static
   * 32-bit program (lib/ABI/libmos32.so). Without a 32-bit mode in the CPU or
   * the kernel, exec fails and a guest's 32-bit apps would need a translator.
   */
  private void check32(String mos32) {
    line("== 32-bit ==");
    line("  Android's 32-bit ABIs: " + (Build.SUPPORTED_32_BIT_ABIS.length == 0 ? "none"
        : String.join(", ", Build.SUPPORTED_32_BIT_ABIS)));
    try {
      Process p = new ProcessBuilder(mos32).redirectErrorStream(true).start();
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      copy(p.getInputStream(), out);
      int st = p.waitFor();
      String o = out.toString("UTF-8").trim();
      if (st == 0 && o.startsWith("32-bit programs run")) {
        line("  " + o);
      } else {
        // exec failed with ENOEXEC, and the exec fallback ran the file as a
        // shell script ("syntax error"): the kernel has no 32-bit mode.
        line("  32-bit programs do not run: the kernel refused a 32-bit program (exit status "
            + st + ": " + o + ")");
      }
    } catch (Exception e) {
      line("  32-bit programs do not run: " + e.getMessage());
    }
  }

  /** Run a helper program; throw with its output if it fails. */
  private static void exec(String... cmd) throws Exception {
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
    try {
      ContentValues v = new ContentValues();
      v.put(MediaStore.MediaColumns.DISPLAY_NAME, "multios-app-out.txt");
      v.put(MediaStore.MediaColumns.MIME_TYPE, "text/plain");
      v.put(MediaStore.MediaColumns.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
      Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, v);
      if (uri == null) return "(could not save a copy to Download)";
      try (OutputStream o = getContentResolver().openOutputStream(uri)) {
        o.write(s.getBytes(StandardCharsets.UTF_8));
      }
      return "(a copy is in Download/, named multios-app-out.txt or similar)";
    } catch (Exception e) {
      return "(could not save a copy to Download: " + e + ")";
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

  private static void copy(InputStream in, OutputStream out) throws IOException {
    byte[] buf = new byte[1 << 16];
    for (int n; (n = in.read(buf)) > 0; ) out.write(buf, 0, n);
  }

  private static String readText(File f) {
    try (InputStream in = new FileInputStream(f)) {
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      copy(in, out);
      return out.toString("UTF-8");
    } catch (IOException e) {
      return null;
    }
  }

  private static void writeText(File f, String s) throws IOException {
    try (OutputStream out = new FileOutputStream(f)) {
      out.write(s.getBytes(StandardCharsets.UTF_8));
    }
  }
}
