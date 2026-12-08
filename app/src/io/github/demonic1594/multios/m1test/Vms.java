package io.github.demonic1594.multios.m1test;

import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;

import java.io.BufferedReader;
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
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * The VMs (docs/M5.md, step 1c): several VMs on one shared tree, as the Android emulator's
 * AVDs share one system image and keep their data to themselves.
 *
 * <p>The app fetches Google's emulator system image once (the zip and SHA-1 ci/guest.sh uses, in
 * the asset image.txt) and stages it with mos-unpack (tools/unpack.c) and the VM configuration
 * (the asset overlay.tar.gz, mkguest --overlay). The read-only partitions (system, vendor, apex,
 * ...) stay in files/vm/shared, which every VM boots on (mos-run -s); the rest of the staged tree,
 * a VM's own files as the image has them (data, dev, metadata, .mos, ...), goes to files/vm/template.
 * The tree is staged again when the image, the overlay or mos-unpack changes; the zip stays for
 * that, and the VMs keep their own files.
 *
 * <p>A VM is files/vm/vms/ID: its name (name), its root (root: the template's files and, for
 * each partition, a link to the shared tree's) and its logs. A reset makes its root afresh from the
 * template, so it boots as a new device would: new data, with Android IDs of its own. The single VM
 * of earlier versions (files/vm/full) becomes VM 1 and keeps its data.
 */
final class Vms {
  static final String[] PARTS = {"system", "system_ext", "product", "vendor", "vendor_dlkm", "odm", "odm_dlkm", "apex"};
  private static final String BASE = "https://dl.google.com/android/repository/sys-img/android/";
  /** The layout of files/vm, in the staging stamp: a new one stages again. */
  private static final String LAYOUT = "shared tree 1";

  /** A VM: its files, and what runs it while it runs. */
  static final class Vm {
    final int id;
    final File dir, root;
    volatile String name;
    volatile Profile profile;  // the device it says it is (docs/M5.md, step 2)
    volatile FullVm runner;
    volatile String busy;  // what is being done to its files ("" or null: nothing)

    Vm(int id, File dir, String name) {
      this.id = id;
      this.dir = dir;
      this.root = new File(dir, "root");
      this.name = name;
    }

    boolean running() {
      FullVm r = runner;
      return r != null && r.running();
    }
  }

  private final Main main;
  final File dir, shared, template, vmsDir;
  final String mosRun, mosRender, mosUnpack;
  private final List<Vm> vms = new ArrayList<>();  // this
  private final Object stageLock = new Object();  // staging, a download included: not this (list())
  private volatile boolean stopping;

  Vms(Main main, File files, String libDir) {
    this.main = main;
    this.dir = new File(files, "vm");
    this.shared = new File(dir, "shared");
    this.template = new File(dir, "template");
    this.vmsDir = new File(dir, "vms");
    this.mosRun = libDir + "/libmosrun.so";
    this.mosRender = libDir + "/libmosrender.so";
    this.mosUnpack = libDir + "/libmosunpack.so";
    File[] ds = vmsDir.listFiles();
    if (ds != null) {
      for (File d : ds) {
        try {
          int id = Integer.parseInt(d.getName());
          String name = Main.readText(new File(d, "name"));
          vms.add(new Vm(id, d, name == null || name.trim().isEmpty() ? "VM " + id : name.trim()));
        } catch (NumberFormatException ignored) {
        }
      }
    }
    vms.sort((a, b) -> Integer.compare(a.id, b.id));
    for (Vm v : vms) loadProfile(v);
    // The single VM of earlier versions: VM 1, with its data. Its partitions become links to the
    // shared tree's when that is staged (stage(), before it boots).
    File old = new File(dir, "full");
    if (vms.isEmpty() && new File(old, ".mos/staged").isFile()) {
      Vm v = new Vm(1, new File(vmsDir, "1"), "VM 1");
      if (v.dir.mkdirs() && old.renameTo(v.root)) {
        new File(v.root, ".mos/staged").delete();
        try {
          Main.writeText(new File(v.dir, "name"), v.name);
        } catch (IOException ignored) {
        }
        loadProfile(v);
        vms.add(v);
        main.line("(the VM of earlier versions, " + old + ", is now VM 1, with its data)");
      }
    }
  }

  synchronized List<Vm> list() {
    return new ArrayList<>(vms);
  }

  synchronized boolean anyRunning() {
    for (Vm v : vms) {
      if (v.running()) return true;
    }
    return false;
  }

  /** Stop a download or staging in progress (the app is going away). */
  void stop() {
    stopping = true;
  }

  /** A new VM, "VM n", made from the template (staged first if need be). */
  Vm create() throws Exception {
    stage();
    Vm v;
    synchronized (this) {
      int id = 1;
      for (Vm x : vms) id = Math.max(id, x.id + 1);
      v = new Vm(id, new File(vmsDir, Integer.toString(id)), "VM " + id);
      v.busy = "being made";
      vms.add(v);
    }
    try {
      if (!v.dir.mkdirs()) throw new IOException("cannot create " + v.dir);
      Main.writeText(new File(v.dir, "name"), v.name);
      loadProfile(v);
      makeRoot(v);
    } catch (Exception e) {
      synchronized (this) {
        vms.remove(v);
      }
      wipe(v.dir);
      throw e;
    } finally {
      v.busy = null;
    }
    return v;
  }

  /**
   * Deletes d, a VM's directory or root: its links to the shared tree first, so that nothing
   * below follows them, then write permission throughout (a guest's read-only directories).
   */
  private static void wipe(File d) throws Exception {
    if (!d.exists()) return;
    File root = new File(d, "root").isDirectory() ? new File(d, "root") : d;
    for (String p : PARTS) {
      File r = new File(root, p);
      if (Files.isSymbolicLink(r.toPath())) r.delete();
    }
    // Its outcome doesn't matter (toybox skips links below; rm says what it couldn't delete).
    new ProcessBuilder("/system/bin/chmod", "-R", "u+w", d.getPath()).redirectErrorStream(true)
        .redirectOutput(new File("/dev/null")).start().waitFor();
    Main.exec("/system/bin/rm", "-rf", d.getPath());
  }

  /**
   * Its profile (vms/ID/profile); a VM without one (made by an earlier version) gets a phone at
   * random, as a new VM does.
   */
  private void loadProfile(Vm v) {
    File f = new File(v.dir, "profile");
    try {
      if (f.isFile()) {
        Profile p = Profile.load(f);
        if (p.fillIn()) p.save(f);  // made by an earlier version: what it lacks (an IMEI)
        v.profile = p;
        return;
      }
    } catch (IOException e) {
      main.line("(" + v.name + ": its profile is unreadable (" + e + "); a new one)");
    }
    Profile p = Profile.make(null);
    try {
      p.save(f);
    } catch (IOException e) {
      main.line("(" + v.name + ": could not save its profile: " + e + ")");
    }
    v.profile = p;
  }

  /** A new identity, from its next start (not while it runs: the guest read the old one). */
  void setProfile(Vm v, Profile p) throws IOException {
    if (v.running()) throw new IOException(v.name + " is running: stop it first");
    p.save(new File(v.dir, "profile"));
    v.profile = p;
  }

  void rename(Vm v, String name) throws IOException {
    v.name = name;
    Main.writeText(new File(v.dir, "name"), name);
  }

  /** Its root afresh from the template: a new device's data. */
  void reset(Vm v) throws Exception {
    if (v.running()) throw new IOException(v.name + " is running");
    stage();
    v.busy = "being reset";
    try {
      wipe(v.root);
      makeRoot(v);
    } finally {
      v.busy = null;
    }
  }

  void delete(Vm v) throws Exception {
    if (v.running()) throw new IOException(v.name + " is running");
    v.busy = "being deleted";
    wipe(v.dir);
    synchronized (this) {
      vms.remove(v);
    }
  }

  /** The template's files, copied as they are (links as links), and the links to the partitions. */
  private void makeRoot(Vm v) throws Exception {
    if (!v.root.mkdirs()) throw new IOException("cannot create " + v.root);
    String[] names = template.list();
    if (names == null || names.length == 0) throw new IOException("the template " + template + " is empty");
    List<String> cmd = new ArrayList<>(Arrays.asList("/system/bin/cp", "-a"));
    for (String n : names) cmd.add(new File(template, n).getPath());
    cmd.add(v.root.getPath() + "/");
    Main.exec(cmd.toArray(new String[0]));
    linkParts(v.root);
  }

  /** In root, each partition a link to the shared tree's (a staged one there goes). */
  private void linkParts(File root) throws Exception {
    for (String p : PARTS) {
      File s = new File(shared, p), r = new File(root, p);
      if (!s.isDirectory()) continue;
      if (Files.isSymbolicLink(r.toPath())) {
        if (s.getPath().equals(Os.readlink(r.getPath()))) continue;
        r.delete();
      } else if (r.exists()) {
        Main.exec("/system/bin/rm", "-rf", r.getPath());
      }
      try {
        Os.symlink(s.getPath(), r.getPath());
      } catch (ErrnoException e) {
        throw new IOException("symlink " + r + ": " + e.getMessage());
      }
    }
  }

  private String stamp() throws Exception {
    String[] image = imageAsset();
    byte[] overlay = Main.readAsset(main, "overlay.tar.gz");
    return image[1] + " " + hex(sha1(overlay)) + " " + hex(sha1(new File(mosUnpack))) + " " + LAYOUT + "\n";
  }

  private String[] imageAsset() throws IOException {
    return new String(Main.readAsset(main, "image.txt"), StandardCharsets.UTF_8).trim().split("\\s+");
  }

  /**
   * Stage the shared tree and the template if they aren't for this app's image, overlay and
   * mos-unpack. Only while no VM runs (they run on the shared tree).
   */
  void stage() throws Exception {
    synchronized (stageLock) {
      stageLocked();
    }
  }

  private void stageLocked() throws Exception {
    stopping = false;
    if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("cannot create " + dir);
    File old = new File(dir, "full");  // an earlier version's, staged only in part (see Vms())
    String stamp = stamp();
    File stampFile = new File(dir, "staged");
    if (stamp.equals(Main.readText(stampFile)) && !old.exists()) return;
    if (anyRunning()) throw new IOException("the image needs staging again: stop the VMs first");
    String[] image = imageAsset();
    String zipName = image[0], zipSha1 = image[1];
    File zip = new File(dir, zipName);
    Main.exec("/system/bin/rm", "-rf", old.getPath(), old.getPath() + ".work");
    if (!zip.isFile()) download(zipName, zipSha1, zip);
    main.line("  staging the image (mos-unpack) into " + shared + ", the VMs' own files into " + template);
    long t0 = SystemClock.elapsedRealtime();
    stampFile.delete();
    Main.exec("/system/bin/rm", "-rf", shared.getPath(), shared.getPath() + ".work", template.getPath());
    int st = stream(new ProcessBuilder(mosUnpack, zip.getPath(), shared.getPath()), "    ");
    if (st != 0) throw new IOException("mos-unpack: exit status " + st);
    File ov = new File(dir, "overlay.tar.gz");
    try (OutputStream o = new FileOutputStream(ov)) {
      o.write(Main.readAsset(main, "overlay.tar.gz"));
    }
    Main.exec("/system/bin/tar", "-xzf", ov.getPath(), "-C", shared.getPath());
    ov.delete();
    if (!template.mkdirs()) throw new IOException("cannot create " + template);
    List<String> parts = Arrays.asList(PARTS);
    String[] names = shared.list();
    for (String n : names == null ? new String[0] : names) {
      if (parts.contains(n)) continue;
      if (!new File(shared, n).renameTo(new File(template, n))) throw new IOException("cannot move " + n + " to " + template);
    }
    // VMs made from an earlier staging keep their files; their links still lead here.
    for (Vm v : list()) {
      if (v.root.isDirectory()) linkParts(v.root);
    }
    Main.writeText(stampFile, stamp);
    main.line(String.format(Locale.ROOT, "  [PASS] staged in %.0f s (the zip stays in %s for the next staging)",
        (SystemClock.elapsedRealtime() - t0) / 1000.0, dir));
  }

  /** Google's zip, resumable, checked against its SHA-1. */
  private void download(String name, String sha1, File dest) throws Exception {
    File part = new File(dir, name + ".part");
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

  private int stream(ProcessBuilder pb, String indent) throws Exception {
    Process p = pb.redirectErrorStream(true).start();
    try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
      for (String s; (s = r.readLine()) != null; ) main.line(indent + s);
    }
    return p.waitFor();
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
