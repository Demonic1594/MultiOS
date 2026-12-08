package io.github.demonic1594.multios.m1test;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A VM's device identity (docs/M5.md, step 2): which phone it says it is (brand, manufacturer,
 * model, device, product name, board, an Android 12 fingerprint of that phone), its serial, its
 * IMEI and its GPU's name. Kept in the VM's directory as name=value lines ({@link #save}); at each
 * start it is written where the guest reads it ({@link #apply}): the props to the VM's
 * /debug_ramdisk/adb_debug.prop, which init reads after every partition's build.prop, the serial
 * to its kernel command line (androidboot.serialno, the runtime's /proc/cmdline), the IMEI for its
 * modem (.mos/modem, the pipe server's), the GPU's name for its renderer (.mos/gpu). The Android
 * ID needs nothing here: it comes with the VM's data.
 *
 * <p>No Android classes: the dev machine runs this as is (docs/M5.md).
 */
final class Profile {
  /** A real phone: the fields its own Android 12 build reports. */
  static final class Device {
    final String label, brand, manufacturer, model, device, name, board, fingerprint, glVendor, glRenderer;
    /** The first 8 digits of its IMEIs (type allocation codes). */
    final String[] tacs;

    Device(String label, String manufacturer, String model, String board, String fingerprint,
        String glVendor, String glRenderer, String... tacs) {
      this.tacs = tacs;
      this.label = label;
      this.manufacturer = manufacturer;
      this.model = model;
      this.board = board;
      this.fingerprint = fingerprint;
      this.glVendor = glVendor;
      this.glRenderer = glRenderer;
      // BRAND/PRODUCT/DEVICE:RELEASE/ID/INCREMENTAL:TYPE/TAGS
      String[] f = fingerprint.split("[/:]");
      this.brand = f[0];
      this.name = f[1];
      this.device = f[2];
    }
  }

  // Type allocation codes, from open lists only: Osmocom's TAC database (tacdb.osmocom.org,
  // CC-BY-SA 3.0) and Wikipedia's "Type Allocation Code" table. Neither has most of these phones:
  // those borrow the code of their maker's nearest phone that has one (OSM_*, WP_*: the source).
  private static final String WP_PIXEL_3A_XL = "35964309", OSM_PIXEL_3 = "35827609",
      OSM_PIXEL_4 = "35293110", WP_PIXEL_4A = "35751110", WP_PIXEL_4A_B = "35751310",
      OSM_ONEPLUS_GM1900 = "86122904";

  /**
   * The phones a profile can be. Fingerprints: MagiskHide Props Config's list of certified ones
   * (common/prints.sh, MIT), their Android 12 builds; GPUs: each phone's chip; IMEI codes: above
   * (a borrowed one is marked).
   */
  static final Device[] DEVICES = {
    new Device("Google Pixel 3", "Google", "Pixel 3", "blueline",
        "google/blueline/blueline:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 630",
        OSM_PIXEL_3),
    new Device("Google Pixel 3 XL", "Google", "Pixel 3 XL", "crosshatch",
        "google/crosshatch/crosshatch:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 630",
        OSM_PIXEL_3 /* borrowed */),
    new Device("Google Pixel 3a", "Google", "Pixel 3a", "sargo",
        "google/sargo/sargo:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 615",
        WP_PIXEL_3A_XL /* borrowed */),
    new Device("Google Pixel 3a XL", "Google", "Pixel 3a XL", "bonito",
        "google/bonito/bonito:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 615",
        WP_PIXEL_3A_XL),
    new Device("Google Pixel 4", "Google", "Pixel 4", "flame",
        "google/flame/flame:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 640",
        OSM_PIXEL_4),
    new Device("Google Pixel 4 XL", "Google", "Pixel 4 XL", "coral",
        "google/coral/coral:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 640",
        OSM_PIXEL_4 /* borrowed */),
    new Device("Google Pixel 4a", "Google", "Pixel 4a", "sunfish",
        "google/sunfish/sunfish:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 618",
        WP_PIXEL_4A, WP_PIXEL_4A_B),
    new Device("Google Pixel 4a (5G)", "Google", "Pixel 4a (5G)", "bramble",
        "google/bramble/bramble:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 620",
        WP_PIXEL_4A /* borrowed */),
    new Device("Google Pixel 5", "Google", "Pixel 5", "redfin",
        "google/redfin/redfin:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 620",
        WP_PIXEL_4A /* borrowed */),
    new Device("Google Pixel 5a", "Google", "Pixel 5a", "barbet",
        "google/barbet/barbet:12/SP1A.210812.015/7679548:user/release-keys", "Qualcomm", "Adreno (TM) 620",
        WP_PIXEL_4A /* borrowed */),
    new Device("Google Pixel 6", "Google", "Pixel 6", "oriole",
        "google/oriole/oriole:12/SD1A.210817.015.A4/7697517:user/release-keys", "ARM", "Mali-G78",
        WP_PIXEL_4A /* borrowed */),
    new Device("Google Pixel 6 Pro", "Google", "Pixel 6 Pro", "raven",
        "google/raven/raven:12/SD1A.210817.015.A4/7697517:user/release-keys", "ARM", "Mali-G78",
        WP_PIXEL_4A /* borrowed */),
    new Device("OnePlus 9 (LE2115)", "OnePlus", "LE2115", "lahaina",
        "OnePlus/OnePlus9/OnePlus9:12/SKQ1.210216.001/R.202109102211:user/release-keys", "Qualcomm", "Adreno (TM) 660",
        OSM_ONEPLUS_GM1900 /* borrowed */),
    new Device("OnePlus 9 India (LE2111)", "OnePlus", "LE2111", "lahaina",
        "OnePlus/OnePlus9_IND/OnePlus9:12/SKQ1.210216.001/R.202109102211:user/release-keys", "Qualcomm", "Adreno (TM) 660",
        OSM_ONEPLUS_GM1900 /* borrowed */),
    new Device("OnePlus 9 Pro (LE2125)", "OnePlus", "LE2125", "lahaina",
        "OnePlus/OnePlus9Pro/OnePlus9Pro:12/SKQ1.210216.001/R.202109102211:user/release-keys", "Qualcomm", "Adreno (TM) 660",
        OSM_ONEPLUS_GM1900 /* borrowed */),
    new Device("OnePlus 9 Pro India (LE2121)", "OnePlus", "LE2121", "lahaina",
        "OnePlus/OnePlus9Pro_IND/OnePlus9Pro:12/SKQ1.210216.001/R.202109011609:user/release-keys", "Qualcomm", "Adreno (TM) 660",
        OSM_ONEPLUS_GM1900 /* borrowed */),
  };

  /** The fields, in the order the file and the list show them. */
  static final String[] KEYS = {
    "device_label", "brand", "manufacturer", "model", "device", "name", "board", "fingerprint", "serial",
    "imei", "gl_vendor", "gl_renderer",
  };

  /** The partitions whose ro.product.PART.* and ro.PART.build.fingerprint the image sets. */
  private static final String[] PARTS = {"system", "system_ext", "product", "vendor", "odm", "vendor_dlkm", "odm_dlkm"};

  private static final SecureRandom RANDOM = new SecureRandom();

  final Map<String, String> values = new LinkedHashMap<>();

  String get(String k) {
    String v = values.get(k);
    return v == null ? "" : v;
  }

  /** A new profile: the given phone (null: one at random), a serial of the kind that phone has. */
  static Profile make(Device d) {
    if (d == null) d = DEVICES[RANDOM.nextInt(DEVICES.length)];
    Profile p = new Profile();
    p.values.put("device_label", d.label);
    p.values.put("brand", d.brand);
    p.values.put("manufacturer", d.manufacturer);
    p.values.put("model", d.model);
    p.values.put("device", d.device);
    p.values.put("name", d.name);
    p.values.put("board", d.board);
    p.values.put("fingerprint", d.fingerprint);
    p.values.put("serial", serial(d));
    p.values.put("imei", imei(d));
    p.values.put("gl_vendor", d.glVendor);
    p.values.put("gl_renderer", d.glRenderer);
    return p;
  }

  /** Pixels' serials are 14 letters and digits starting with digits; OnePlus's 8 hex digits. */
  static String serial(Device d) {
    String hex = "0123456789abcdef", alnum = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    StringBuilder b = new StringBuilder();
    if (d.manufacturer.equals("OnePlus")) {
      for (int i = 0; i < 8; i++) b.append(hex.charAt(RANDOM.nextInt(16)));
    } else {
      for (int i = 0; i < 2; i++) b.append((char) ('0' + RANDOM.nextInt(10)));
      for (int i = 0; i < 12; i++) b.append(alnum.charAt(RANDOM.nextInt(alnum.length())));
    }
    return b.toString();
  }

  /**
   * An IMEI of that phone: one of its type allocation codes, 6 digits at random (the unit), and
   * the check digit (Luhn's, as 3GPP TS 23.003 has it).
   */
  static String imei(Device d) {
    StringBuilder b = new StringBuilder(d.tacs[RANDOM.nextInt(d.tacs.length)]);
    for (int i = 0; i < 6; i++) b.append((char) ('0' + RANDOM.nextInt(10)));
    return b.append(luhn(b)).toString();
  }

  /** The check digit of 14 digits: every second one doubled (its digits summed), to a multiple of 10. */
  static char luhn(CharSequence digits) {
    int sum = 0;
    for (int i = 0; i < digits.length(); i++) {
      int v = digits.charAt(i) - '0';
      if (i % 2 == 1) v = v * 2 > 9 ? v * 2 - 9 : v * 2;
      sum += v;
    }
    return (char) ('0' + (10 - sum % 10) % 10);
  }

  /** The phone it is, or null (a label no longer in the list). */
  Device device() {
    for (Device d : DEVICES) if (d.label.equals(get("device_label"))) return d;
    return null;
  }

  /**
   * A profile an earlier version made lacks fields added since (the IMEI): add them, of the phone
   * it is. True if it added any (save it then).
   */
  boolean fillIn() {
    Device d = device();
    if (!get("imei").isEmpty() || d == null) return false;
    values.put("imei", imei(d));
    return true;
  }

  static Profile load(File f) throws IOException {
    Profile p = new Profile();
    for (String l : read(f).split("\n")) {
      int eq = l.indexOf('=');
      if (eq > 0 && !l.startsWith("#")) p.values.put(l.substring(0, eq), l.substring(eq + 1));
    }
    return p;
  }

  void save(File f) throws IOException {
    StringBuilder b = new StringBuilder("# The VM's device identity (Profile.java)\n");
    for (Map.Entry<String, String> e : values.entrySet()) b.append(e.getKey()).append('=').append(e.getValue()).append('\n');
    File tmp = new File(f.getPath() + ".tmp");
    write(tmp, b.toString());
    if (!tmp.renameTo(f)) throw new IOException("could not write " + f);
  }

  /** The props for /debug_ramdisk/adb_debug.prop. */
  Map<String, String> props() {
    Map<String, String> m = new LinkedHashMap<>();
    String[] fp = get("fingerprint").split("[/:]");  // brand name device release id incremental type tags
    String[][] product = {
      {"brand", get("brand")}, {"manufacturer", get("manufacturer")}, {"model", get("model")},
      {"device", get("device")}, {"name", get("name")},
    };
    for (String[] kv : product) {
      m.put("ro.product." + kv[0], kv[1]);
      for (String part : PARTS) m.put("ro.product." + part + "." + kv[0], kv[1]);
    }
    m.put("ro.product.board", get("board"));
    m.put("ro.build.product", get("device"));
    m.put("ro.build.fingerprint", get("fingerprint"));
    for (String part : PARTS) m.put("ro." + part + ".build.fingerprint", get("fingerprint"));
    m.put("ro.bootimage.build.fingerprint", get("fingerprint"));
    m.put("ro.build.characteristics", "nosdcard");  // the image says "emulator"; these phones, nosdcard
    if (fp.length >= 8) {
      m.put("ro.build.id", fp[4]);
      m.put("ro.build.display.id", fp[4] + " " + fp[7]);
      m.put("ro.build.version.incremental", fp[5]);
      m.put("ro.build.tags", fp[7]);
      m.put("ro.build.description", get("name") + "-" + fp[6] + " " + fp[3] + " " + fp[4] + " " + fp[5] + " " + fp[7]);
    }
    return m;
  }

  /** Write it where the guest reads it, in the VM's root (before it boots). */
  void apply(File root) throws IOException {
    StringBuilder b = new StringBuilder("# MultiOS: this VM's device identity (its profile), read by init last\n");
    for (Map.Entry<String, String> e : props().entrySet()) b.append(e.getKey()).append('=').append(e.getValue()).append('\n');
    File dr = new File(root, "debug_ramdisk");
    if (!dr.isDirectory() && !dr.mkdirs()) throw new IOException("no " + dr);
    write(new File(dr, "adb_debug.prop"), b.toString());

    File cmdline = new File(root, ".mos/proc/cmdline");
    List<String> args = new ArrayList<>();
    if (cmdline.isFile()) {
      for (String a : read(cmdline).trim().split("\\s+")) {
        if (!a.isEmpty() && !a.startsWith("androidboot.serialno=")) args.add(a);
      }
    }
    if (!get("serial").isEmpty()) args.add("androidboot.serialno=" + get("serial"));
    write(cmdline, String.join(" ", args) + "\n");

    write(new File(root, ".mos/gpu"), "vendor=" + get("gl_vendor") + "\nrenderer=" + get("gl_renderer") + "\n");

    File modem = new File(root, ".mos/modem");  // no IMEI, no modem (the pipe server's)
    if (!get("imei").isEmpty()) write(modem, "imei=" + get("imei") + "\n");
    else modem.delete();
  }

  /** After the boot: init has read the props, and a guest app shouldn't find them. */
  static void hide(File root) {
    new File(root, "debug_ramdisk/adb_debug.prop").delete();
  }

  /**
   * Settings' "Device name" (Settings.Global device_name) is the model the guest had at its first
   * boot, kept in its data: the image's, or an earlier profile's. True if name is one of those (so
   * not one the user gave it): a model from the shared tree's build.prop files, or a profile's.
   */
  static boolean stockName(String name, File shared) {
    if (name.isEmpty() || name.equals("null")) return true;
    for (Device d : DEVICES) if (d.model.equals(name)) return true;
    for (String part : PARTS) {
      for (String f : new String[] {part + "/build.prop", part + "/etc/build.prop"}) {
        File bp = new File(shared, f);
        if (!bp.isFile()) continue;
        try {
          for (String l : read(bp).split("\n")) {
            int eq = l.indexOf('=');
            if (eq > 0 && l.startsWith("ro.product.") && l.substring(0, eq).endsWith(".model")
                && l.substring(eq + 1).trim().equals(name)) return true;
          }
        } catch (IOException e) {
          // unreadable: not a model from it
        }
      }
    }
    return false;
  }

  /**
   * The string in a `service call` reply after its status (a Parcel's String16: a length, then
   * UTF-16 units two to each 32-bit word, as `service` prints them in hex), or "" (an error, null).
   */
  static String parcelString(String out) {
    List<String> words = new ArrayList<>();
    java.util.regex.Pattern word = java.util.regex.Pattern.compile("\\b[0-9a-fA-F]{8}\\b");
    for (String l : out.split("\n")) {
      java.util.regex.Matcher m = word.matcher(l.replaceAll("'[^']*'", " ").replaceAll("0x[0-9a-fA-F]+:", " "));
      while (m.find()) words.add(m.group());
    }
    if (words.size() < 2 || !words.get(0).equals("00000000")) return "";
    long n = Long.parseLong(words.get(1), 16);
    if (n <= 0 || n > 256) return "";
    StringBuilder b = new StringBuilder();
    for (int i = 2; i < words.size() && b.length() < n; i++) {
      long w = Long.parseLong(words.get(i), 16);
      b.append((char) (w & 0xffff));
      if (b.length() < n) b.append((char) (w >>> 16));
    }
    return b.length() == n ? b.toString() : "";
  }

  /** One line for the list. */
  String summary() {
    return get("device_label").isEmpty() ? get("model") : get("device_label");
  }

  /** Every field, a line each. */
  String describe() {
    StringBuilder b = new StringBuilder();
    for (String k : KEYS) b.append(k).append(": ").append(get(k)).append('\n');
    return b.toString().trim();
  }

  private static String read(File f) throws IOException {
    try (InputStream in = new FileInputStream(f)) {
      java.io.ByteArrayOutputStream o = new java.io.ByteArrayOutputStream();
      byte[] buf = new byte[8192];
      for (int n; (n = in.read(buf)) > 0; ) o.write(buf, 0, n);
      return o.toString("UTF-8");
    }
  }

  private static void write(File f, String s) throws IOException {
    try (OutputStream o = new FileOutputStream(f)) {
      o.write(s.getBytes(StandardCharsets.UTF_8));
    }
  }

  /** The dev machine: java Profile.java ROOT [LABEL] writes a profile's files into a VM's root. */
  public static void main(String[] a) throws IOException {
    Device d = null;
    for (Device x : DEVICES) if (a.length > 1 && x.label.equals(a[1])) d = x;
    Profile p = make(d);
    p.apply(new File(a[0]));
    System.out.println(p.describe());
  }
}
