#!/usr/bin/env python3
"""Build a MultiOS guest root from an Android system image.

Reads an emulator or GSI image (GPT disk with a `super` partition, a raw
`super` image, or a raw ext4 partition), extracts the system, system_ext,
product and vendor partitions with debugfs (e2fsprogs; no root, no mount),
flattens the APEXes into /apex/<name>/ the way apexd would mount them, and
rewrites absolute symlinks as relative ones so they resolve inside the guest
root instead of on the host.

  mkguest.py IMAGE STAGING                       # full tree
  mkguest.py IMAGE STAGING --overlay OVERLAY.tar.gz   # full tree, and what
      # the steps after staging wrote (for tools/unpack.c's trees)
  mkguest.py IMAGE STAGING --only /system/bin/toybox --out MINI
      # MINI = just those programs, their interpreter and every library they
      # need (DT_NEEDED closure, searched as the guest's linker namespaces
      # do), plus the files in MINIMAL_EXTRAS; files in MINIMAL_SLIM keep
      # only what the minimal tree's programs read

Both also get /sys/fs/selinux: the guest's selinuxfs view (make_selinuxfs),
stand-ins for the boot daemons whose work is done here or by the runtime
(ueventd, apexd: install_standins; a minimal tree also gets MINIMAL_STANDINS
for what it leaves out, and bpfloader's),
the VM's kernel command line (.mos/proc/cmdline), with --kernel the VM's
kernel identity (write_kernel: .mos/proc/version, config.gz, uname), the VM's configuration
(vm_config: fstab, properties, low memory killer parameters) and, for guest
processes run before a boot, the build properties (write_props).

Stdlib only. Needs `debugfs` on PATH.
"""
import argparse
import glob
import gzip
import lzma
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

SECTOR = 512
LP_GEOMETRY_MAGIC = 0x616C4467
LP_HEADER_MAGIC = 0x414C5030
EXT4_MAGIC = b"\x53\xef"
PARTITIONS = ("system", "system_ext", "product", "vendor")
HOST_ONLY = ("/proc", "/sys", "/dev")  # symlinks into these keep pointing at the host

# Always copied into a minimal tree (globs, guest paths): what init and the
# dynamic linker read besides the programs' own libraries.
MINIMAL_EXTRAS = (
    "/init.environ.rc", "/system/build.prop", "/system/etc/linker.config.pb",
    "/system/etc/public.libraries.txt", "/apex/apex-info-list.xml",
    # linkerconfig's library lists (the LL-NDK, VNDK and sanitizer libraries):
    # it stops without them once an APEX has programs of its own
    "/system/etc/*.libraries.txt", "/apex/com.android.vndk.*/etc/*.libraries.*.txt",
    "/apex/*/apex_manifest.pb", "/apex/*/etc/linker.config.pb",
    "/*/etc/selinux/*_contexts",  # service, property, file contexts (servicemanager...)
    # init: its rc files, the property files it loads, what libprocessgroup reads
    "/system/etc/init/hw/*.rc", "/system/etc/init/*.rc", "/system_ext/etc/init/*.rc",
    "/product/etc/init/*.rc", "/odm/etc/init/*.rc", "/vendor/etc/init/*.rc", "/vendor/etc/init/hw/*.rc",
    "/*/build.prop", "/*/etc/build.prop", "/*/default.prop", "/vendor/odm/etc/build.prop",
    "/system/etc/cgroups.json", "/system/etc/task_profiles.json", "/vendor/etc/fstab.*",
    "/sys/module/lowmemorykiller/parameters/*",
    "/*/etc/vintf/*.xml", "/*/etc/vintf/manifest/*.xml",  # the HALs a device has (lshal)
    "/.mos/boot-properties",  # the pipe server's (BOOT_PROPERTIES_FILE)
)
# Files that a minimal tree gets slimmed (zip archives: guest path -> the
# entries kept, by prefix). The boot animation reads framework-res.apk's
# manifest (the asset manager checks it is there) and its two logo images,
# not its 36 MB resource table.
MINIMAL_SLIM = {
    "/system/framework/framework-res.apk": ("AndroidManifest.xml", "assets/images/"),
}
# Empty directories a minimal tree still needs.
MINIMAL_DIRS = ("/linkerconfig", "/data/local/tmp", "/proc", "/sys", "/dev", "/sys/kernel/tracing/events")


# ---- image layout -----------------------------------------------------------
def gpt_partitions(f):
    f.seek(512)
    hdr = f.read(92)
    if hdr[:8] != b"EFI PART":
        return None
    lba, count, size = struct.unpack_from("<QII", hdr, 72)
    f.seek(lba * SECTOR)
    out = {}
    for _ in range(count):
        e = f.read(size)
        first, last = struct.unpack_from("<QQ", e, 32)
        if first:
            name = e[56:128].decode("utf-16le").rstrip("\0")
            out[name] = (first * SECTOR, (last - first + 1) * SECTOR)
    return out


def is_ext4(f, off):
    f.seek(off + 1080)
    return f.read(2) == EXT4_MAGIC


def lp_partitions(f, base):
    """Logical partitions of a dynamic-partitions `super` at byte offset base."""
    f.seek(base + 4096)
    if struct.unpack("<I", f.read(4))[0] != LP_GEOMETRY_MAGIC:
        return None
    f.seek(base + 3 * 4096)  # reserved 4 KiB + two geometry copies
    h = f.read(256)
    magic, _major, _minor, header_size = struct.unpack_from("<IHHI", h, 0)
    if magic != LP_HEADER_MAGIC:
        raise SystemExit("super: bad metadata header")
    o = 4 + 2 + 2 + 4 + 32 + 4 + 32
    (p_off, p_n, p_sz), (e_off, e_n, e_sz) = [struct.unpack_from("<III", h, o + 12 * i) for i in range(2)]
    f.seek(base + 3 * 4096 + header_size)
    tables = f.read(max(p_off + p_n * p_sz, e_off + e_n * e_sz))
    extents = [struct.unpack_from("<QIQI", tables, e_off + i * e_sz) for i in range(e_n)]
    out = {}
    for i in range(p_n):
        p = tables[p_off + i * p_sz:][:p_sz]
        name = p[:36].rstrip(b"\0").decode()
        _attr, first, n, _group = struct.unpack_from("<IIII", p, 36)
        # (num_sectors, target_type 0=linear 1=zero, target_data, source)
        out[name] = [(ns * SECTOR, tt, td * SECTOR + base) for ns, tt, td, _src in extents[first:first + n]]
    return out


def extract_partitions(image, tmp):
    """Write each wanted partition of `image` as a standalone ext4 file in tmp."""
    out = {}
    with open(image, "rb") as f:
        gpt = gpt_partitions(f)
        regions = {}
        if gpt:
            for name, (off, size) in gpt.items():
                regions[name] = [(size, 0, off)]
            if "super" in gpt:
                regions.update(lp_partitions(f, gpt["super"][0]) or {})
        else:
            lp = lp_partitions(f, 0)
            if lp:
                regions = lp
            elif is_ext4(f, 0):
                regions = {"system": [(os.path.getsize(image), 0, 0)]}
        for name in PARTITIONS:
            # A/B images name them system_a etc.
            ext = regions.get(name) or regions.get(name + "_a")
            if not ext or not any(n for n, _, _ in ext):
                continue
            dst = os.path.join(tmp, name + ".img")
            with open(dst, "wb") as w:
                for nbytes, kind, src in ext:
                    if kind == 1:
                        w.seek(nbytes, 1)
                        continue
                    f.seek(src)
                    left = nbytes
                    while left:
                        chunk = f.read(min(left, 1 << 22))
                        if not chunk:
                            raise SystemExit(f"{name}: image truncated")
                        w.write(chunk)
                        left -= len(chunk)
                w.truncate()
            with open(dst, "rb") as chk:
                if not is_ext4(chk, 0):
                    print(f"  skipping {name}: not ext4 (erofs is not supported yet)", file=sys.stderr)
                    continue
            out[name] = dst
    if "system" not in out:
        raise SystemExit("no ext4 system partition found in " + image)
    return out


def make_owner_writable(top):
    """Give the owner rw (and x on directories) on everything under top.

    The image's modes (e.g. 0555 directories) would stop a non-root user from
    moving and pruning the tree. The guest's real modes and owners are the
    runtime's business (metadata table), not the host file system's.
    """
    for d, dirs, files in os.walk(top):
        for name in dirs + files:
            p = os.path.join(d, name)
            if os.path.islink(p):
                continue
            mode = stat.S_IMODE(os.lstat(p).st_mode)
            want = mode | (0o700 if name in dirs else 0o600)
            if want != mode:
                os.chmod(p, want)


def rdump_root(img, dest):
    """Dump the filesystem's root directory contents into dest."""
    tmp = tempfile.mkdtemp(dir=os.path.dirname(dest) or ".")
    try:
        r = subprocess.run(["debugfs", "-R", f"rdump / {tmp}", img], capture_output=True, text=True)
        if r.returncode:
            raise SystemExit(f"debugfs failed on {img}: {r.stderr}")
        make_owner_writable(tmp)
        os.makedirs(dest, exist_ok=True)
        for name in os.listdir(tmp):
            if name == "lost+found":
                continue
            src = os.path.join(tmp, name)
            dst = os.path.join(dest, name)
            if os.path.lexists(dst) and os.path.isdir(dst) and not os.path.islink(dst) and not os.listdir(dst):
                os.rmdir(dst)
            if os.path.lexists(dst):
                continue
            os.rename(src, dst)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# ---- APEX flattening --------------------------------------------------------
def apex_manifest(pb):
    """(name, version) from apex_manifest.pb: fields 1 (string) and 2 (int64)."""
    def varint(i):
        v = shift = 0
        while True:
            b = pb[i]; i += 1
            v |= (b & 0x7F) << shift; shift += 7
            if not b & 0x80:
                return v, i
    i, name, version = 0, None, 0
    while i < len(pb):
        key, i = varint(i)
        field, wire = key >> 3, key & 7
        if wire == 0:
            val, i = varint(i)
            if field == 2:
                version = val
        elif wire == 2:
            ln, i = varint(i)
            if field == 1:
                name = pb[i:i + ln].decode()
            i += ln
        elif wire == 5:
            i += 4
        elif wire == 1:
            i += 8
        else:
            raise ValueError("unexpected wire type in apex_manifest.pb")
    if not name:
        raise ValueError("apex_manifest.pb has no name")
    return name, version


def flatten_apexes(root, tmp):
    apex_dir = os.path.join(root, "system", "apex")
    if not os.path.isdir(apex_dir):
        return []
    names, infos = [], []
    for fn in sorted(os.listdir(apex_dir)):
        path = os.path.join(apex_dir, fn)
        if not fn.endswith((".apex", ".capex")) or not os.path.isfile(path):
            continue
        z = zipfile.ZipFile(path)
        if fn.endswith(".capex"):
            z = zipfile.ZipFile(z.open("original_apex"))
        name, version = apex_manifest(z.read("apex_manifest.pb"))
        payload = os.path.join(tmp, name + ".img")
        with z.open("apex_payload.img") as src, open(payload, "wb") as dst:
            shutil.copyfileobj(src, dst, 1 << 22)
        with open(payload, "rb") as chk:
            if not is_ext4(chk, 0):
                print(f"  skipping apex {name}: payload is not ext4", file=sys.stderr)
                os.unlink(payload)
                continue
        dest = os.path.join(root, "apex", name)
        shutil.rmtree(dest, ignore_errors=True)
        rdump_root(payload, dest)
        os.unlink(payload)
        names.append(name)
        infos.append((name, "/system/apex/" + fn, version))
    # What apexd writes at boot; linkerconfig and others read it.
    with open(os.path.join(root, "apex", "apex-info-list.xml"), "w") as x:
        x.write('<?xml version="1.0" encoding="utf-8"?>\n<apex-info-list>\n')
        for name, path, version in infos:
            x.write(f'    <apex-info moduleName="{name}" modulePath="{path}" '
                    f'preinstalledModulePath="{path}" versionCode="{version}" versionName="" '
                    f'isFactory="true" isActive="true" lastUpdateMillis="0" '
                    f'provideSharedApexLibs="false" />\n')
        x.write("</apex-info-list>\n")
    return names


# ---- symlinks ---------------------------------------------------------------
def relativize_symlinks(root):
    n = 0
    for d, dirs, files in os.walk(root):
        for name in dirs + files:
            p = os.path.join(d, name)
            if not os.path.islink(p):
                continue
            t = os.readlink(p)
            if not t.startswith("/") or any(t == h or t.startswith(h + "/") for h in HOST_ONLY):
                continue
            guest_dir = "/" + os.path.relpath(d, root) if d != root else "/"
            rel = os.path.relpath(os.path.normpath(t), guest_dir.replace("/.", "/"))
            os.unlink(p)
            os.symlink(rel, p)
            n += 1
    return n


# ---- overlay ----------------------------------------------------------------
# The phone stages a tree itself (tools/unpack.c, from Google's zip) and gets
# the rest from mkguest: what the steps after staging write (selinuxfs view,
# stand-ins, kernel identity, VM configuration, properties), as a tar.gz to
# unpack over it. ci/guest.sh checks the two trees agree.
def tree_state(root):
    """Each path under root -> what a later step's write would change."""
    out = {}
    for d, dirs, files in os.walk(root):
        for name in dirs + files:
            p = os.path.join(d, name)
            st = os.lstat(p)
            kind = stat.S_IFMT(st.st_mode)
            if stat.S_ISDIR(st.st_mode):  # a directory changes with its entries; only a new one or a new mode counts
                out[os.path.relpath(p, root)] = (kind, stat.S_IMODE(st.st_mode))
            else:
                out[os.path.relpath(p, root)] = (kind, stat.S_IMODE(st.st_mode), st.st_size, st.st_mtime_ns,
                                                 os.readlink(p) if stat.S_ISLNK(st.st_mode) else None)
    return out


def write_overlay(root, before, dest):
    after = tree_state(root)
    gone = sorted(set(before) - set(after))
    if gone:
        raise SystemExit("--overlay: a step removed " + ", ".join(gone[:5]) + " (an overlay can't)")
    changed = sorted(p for p in after if before.get(p) != after[p])
    with tarfile.open(dest, "w:gz") as tar:
        for rel in changed:
            path = os.path.join(root, rel)
            info = tar.gettarinfo(path, "./" + rel)
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            if info.isfile():
                with open(path, "rb") as f:
                    tar.addfile(info, f)
            else:
                tar.addfile(info)
    return len(changed)


# ---- minimal closure --------------------------------------------------------
def guest_resolve(root, gpath, chain):
    """Resolve gpath inside root, following symlinks; record every hop in chain."""
    parts = [p for p in gpath.split("/") if p]
    cur = []
    hops = 0
    while parts:
        part = parts.pop(0)
        if part == ".":
            continue
        if part == "..":
            if cur:
                cur.pop()
            continue
        cur.append(part)
        host = os.path.join(root, *cur)
        if os.path.islink(host):
            hops += 1
            if hops > 40:
                raise SystemExit("symlink loop at /" + "/".join(cur))
            chain.add("/" + "/".join(cur))
            t = os.readlink(host)
            cur.pop()
            if t.startswith("/"):
                cur = []
            parts = [p for p in t.split("/") if p] + parts
    return "/" + "/".join(cur)


def elf_deps(path):
    """(interp, [needed]) of an ELF file, or None if it isn't one."""
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF":
        return None
    is64 = data[4] == 2
    if is64:
        phoff, = struct.unpack_from("<Q", data, 32); phentsize, phnum = struct.unpack_from("<HH", data, 54)
    else:
        phoff, = struct.unpack_from("<I", data, 28); phentsize, phnum = struct.unpack_from("<HH", data, 42)
    loads, interp, dyn = [], None, None
    for i in range(phnum):
        o = phoff + i * phentsize
        if is64:
            ptype, _fl, off, vaddr, _pa, filesz = struct.unpack_from("<IIQQQQ", data, o)
        else:
            ptype, off, vaddr, _pa, filesz = struct.unpack_from("<IIIII", data, o)
        if ptype == 1:
            loads.append((vaddr, off, filesz))
        elif ptype == 3:
            interp = data[off:off + filesz].rstrip(b"\0").decode()
        elif ptype == 2:
            dyn = (off, filesz)
    needed, strtab = [], None
    if dyn:
        fmt, size = ("<qQ", 16) if is64 else ("<iI", 8)
        entries = [struct.unpack_from(fmt, data, dyn[0] + i * size) for i in range(dyn[1] // size)]
        for tag, val in entries:
            if tag == 5:  # DT_STRTAB (vaddr)
                for va, off, fs in loads:
                    if va <= val < va + fs:
                        strtab = off + (val - va)
        for tag, val in entries:
            if tag == 1 and strtab is not None:
                end = data.index(b"\0", strtab + val)
                needed.append(data[strtab + val:end].decode())
    return interp, needed


VENDOR_SIDE = ("/vendor/", "/odm/", "/apex/com.android.vndk.")


def lib_dirs(root, lib, obj="/system/bin/sh"):
    """Where the guest's dynamic linker finds a library NEEDED by the object
    at guest path obj. An object in an APEX finds its APEX's own copy first
    (each APEX is an isolated namespace). The vendor side (vendor and odm
    programs and libraries, and the VNDK) has its own namespaces
    (linkerconfig's [vendor] section): vendor directories first, then the
    VNDK APEX, then the system's LL-NDK libraries; it never gets the
    system's copy of a VNDK library."""
    apex = os.path.join(root, "apex")
    apexes = sorted(os.listdir(apex)) if os.path.isdir(apex) else []
    own = [f"/apex/{obj.split('/')[2]}/{lib}"] if obj.startswith("/apex/") else []
    bionic = [f"/apex/com.android.runtime/{lib}/bionic", f"/apex/com.android.runtime/{lib}"]
    if obj.startswith(VENDOR_SIDE):
        return (own + [f"/odm/{lib}", f"/vendor/{lib}", f"/vendor/{lib}/hw", f"/vendor/{lib}/egl"]
                + [f"/apex/{a}/{lib}" for a in apexes if a.startswith("com.android.vndk.")]
                + [f"/system/{lib}"] + bionic)
    dirs = own + [f"/system/{lib}"] + bionic + [f"/apex/{a}/{lib}" for a in apexes]
    dirs += [f"/system_ext/{lib}", f"/product/{lib}", f"/vendor/{lib}"]
    return dirs


def closure(root, programs):
    files, links = set(), set()
    todo = list(programs)
    while todo:
        g = todo.pop()
        real = guest_resolve(root, g, links)
        if real in files:
            continue
        host = os.path.join(root, real.lstrip("/"))
        if not os.path.isfile(host):
            raise SystemExit(f"missing in guest tree: {g}")
        files.add(real)
        deps = elf_deps(host)
        if not deps:
            continue
        interp, needed = deps
        lib = "lib64" if open(host, "rb").read(5)[4] == 2 else "lib"
        if interp:
            todo.append(interp)
        for n in needed:
            for d in lib_dirs(root, lib, real):
                cand = f"{d}/{n}"
                if os.path.lexists(os.path.join(root, cand.lstrip("/"))):
                    todo.append(cand)
                    break
            else:
                raise SystemExit(f"{g}: needed library {n} not found in guest tree")
    return files, links


def program_links(root, files):
    """Symlinks in the bin directories that lead to an included program
    (toybox's ls, cat, ...), so shells in a minimal tree find them by name."""
    links = set()
    dirs = ["/system/bin", "/system/xbin", "/vendor/bin", "/product/bin", "/system_ext/bin"]
    apex = os.path.join(root, "apex")
    if os.path.isdir(apex):
        dirs += [f"/apex/{a}/bin" for a in sorted(os.listdir(apex))]
    for d in dirs:
        hd = os.path.join(root, d.lstrip("/"))
        if not os.path.isdir(hd) or os.path.islink(hd):
            continue
        for name in sorted(os.listdir(hd)):
            g = f"{d}/{name}"
            if not os.path.islink(os.path.join(hd, name)):
                continue
            chain = set()
            try:
                real = guest_resolve(root, g, chain)
            except SystemExit:
                continue
            if real in files:
                links |= chain
    return links


def slim_zip(src, dst, keep):
    """dst = the zip archive src with only the entries whose names start
    with one of keep (each entry as it was stored)."""
    with zipfile.ZipFile(src) as zi, zipfile.ZipFile(dst + ".tmp", "w") as zo:
        for info in zi.infolist():
            if info.filename.startswith(keep):
                zo.writestr(info, zi.read(info), compress_type=info.compress_type)
    os.replace(dst + ".tmp", dst)


def copy_subset(root, out, files, links):
    for g in sorted(files | links):
        src = os.path.join(root, g.lstrip("/"))
        dst = os.path.join(out, g.lstrip("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.lexists(dst):
            continue
        if os.path.islink(src):
            os.symlink(os.readlink(src), dst)
        else:
            shutil.copy2(src, dst)


# ---- boot -----------------------------------------------------------------------
# Daemons of the boot whose work is done before the guest starts, replaced by
# scripts that report it done (init waits for both, and reboots if apexd
# fails):
#  - ueventd populates /dev from the kernel's devices ("coldboot") and sets
#    ro.cold_boot_done; the runtime provides the guest's /dev instead.
#  - apexd mounts the APEXes ("bootstrap", then "activated", "ready");
#    flatten_apexes did that here.
STANDINS = {
    "/system/bin/ueventd": """#!/system/bin/sh
# MultiOS stand-in for ueventd: the runtime provides /dev, so there is no
# coldboot to do. It stays, as ueventd does (init restarts critical services).
setprop ro.cold_boot_done true
while :; do sleep 86400; done
""",
    "/system/bin/apexd": """#!/system/bin/sh
# MultiOS stand-in for apexd: the APEXes are already in /apex (flattened when
# the guest tree was built), as apexd would mount them. It reports what init
# waits for, in apexd's order: "activated" when started in post-fs-data, and
# "ready" once init has run apexd-snapshotde, later in post-fs-data.
case "$1" in
  --snapshotde) setprop apexd.status ready ;;
  --*) ;;
  *) setprop apexd.status activated ;;
esac
exit 0
""",
}

# The minimal tree's bpfloader: a stand-in, as the tree has no netd for its
# maps. The full tree runs Google's bpfloader, on the runtime's bpf maps
# (docs/M4.md, step 2b), and netd stops without them.
MINIMAL_BPFLOADER = {
    "/system/bin/bpfloader": """#!/system/bin/sh
# MultiOS stand-in for bpfloader in a minimal tree, which has no netd to use
# its maps. It reports what init waits for; nothing is loaded.
setprop bpf.progs_loaded 1
exit 0
""",
}


# Programs a minimal tree leaves out but init waits for: there, stand-ins
# that report what init waits for. (The full tree runs the real ones.)
MINIMAL_STANDINS = {
    "/system/bin/odsign": """#!/system/bin/sh
# MultiOS stand-in for odsign in a minimal tree, which has no keystore or
# ART artifacts to sign: init's post-fs-data waits for odsign.key.done,
# which odsign sets in any case once it is done with its key. Like odsign,
# it then has init stop it (its service isn't oneshot).
setprop odsign.key.done 1
setprop odsign.verification.done 1
setprop ctl.stop odsign
exit 0
""",
}


def install_standins(root, standins=STANDINS):
    for gpath, text in standins.items():
        path = os.path.join(root, gpath.lstrip("/"))
        if os.path.lexists(path):
            os.unlink(path)
        with open(path, "w") as f:
            f.write(text)
        os.chmod(path, 0o755)
    return sorted(standins)


def write_cmdline(root):
    """The VM's kernel command line (the runtime shows it as /proc/cmdline):
    the hardware the vendor partition is for, from its init.<hardware>.rc,
    so init loads that rc file and the vendor's HALs by name; and, for an
    emulator image, androidboot.qemu=1, as the emulator boots it (its HALs
    read ro.boot.qemu: without it the RIL takes the Cuttlefish modem path
    and retries a vsock connection with no pause, about 19,000 times a
    second, which floods the log)."""
    hw = sorted(f[len("init."):-len(".rc")] for f in os.listdir(os.path.join(root, "vendor/etc/init/hw"))
                if f.startswith("init.") and f.endswith(".rc")) if os.path.isdir(
        os.path.join(root, "vendor/etc/init/hw")) else []
    line = " ".join(f"androidboot.hardware={h}" for h in hw[:1])
    if hw[:1] == ["ranchu"]:
        line += " androidboot.qemu=1"
    d = os.path.join(root, ".mos/proc")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "cmdline"), "w") as f:
        f.write(line + "\n")
    return line


# The VM's kernel identity: the image's own kernel (the zip's kernel-ranchu),
# not the host's. The framework checks the kernel against its compatibility
# matrix at boot (VintfObject.verifyBuildAtBoot: the version must be one the
# matrix lists, the configuration must have what it requires) and warns "There's
# an internal problem with your device" otherwise; and the host's kernel is
# the host's fingerprint. The runtime shows these as uname's release and
# version, /proc/version, /proc/config.gz and kernel.osrelease/version.
def lz4_legacy(data):
    """Decompress an LZ4 legacy frame (the kernel's lz4 payloads)."""
    out = bytearray()
    p = 4  # the magic
    while p + 4 <= len(data):
        size = struct.unpack_from("<I", data, p)[0]
        if size == 0x184C2102:  # a concatenated frame
            p += 4
            continue
        if size == 0 or size > len(data) - p - 4:
            break
        src, i, end = data, p + 4, p + 4 + size
        while i < end:
            tok = src[i]
            i += 1
            n = tok >> 4
            if n == 15:
                while True:
                    b = src[i]
                    i += 1
                    n += b
                    if b != 255:
                        break
            out += src[i:i + n]
            i += n
            if i >= end:
                break
            off = src[i] | src[i + 1] << 8
            i += 2
            m = tok & 15
            if m == 15:
                while True:
                    b = src[i]
                    i += 1
                    m += b
                    if b != 255:
                        break
            m += 4
            st = len(out) - off
            if off >= m:
                out += out[st:st + m]
            else:
                for k in range(m):
                    out.append(out[st + k])
        p = end
    return bytes(out)


def kernel_image(data):
    """The uncompressed kernel: an arm64 Image.gz, or an x86 bzImage's payload."""
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    if data[0x202:0x206] == b"HdrS":  # x86 boot protocol: payload after the setup code
        setup = ((data[0x1f1] or 4) + 1) * 512
        off, size = struct.unpack_from("<II", data, 0x248)
        payload = data[setup + off:setup + off + size]
        if payload[:2] == b"\x1f\x8b":
            return gzip.decompress(payload)
        if payload[:6] == b"\xfd7zXZ\x00":
            return lzma.decompress(payload)
        if payload[:4] == b"\x02\x21\x4c\x18":
            return lz4_legacy(payload)
    return data


def write_kernel(root, kernel):
    """.mos/proc/{version,config.gz,uname,sys/kernel/*} from the kernel binary."""
    img = kernel_image(open(kernel, "rb").read())
    banner = re.search(rb"Linux version (\S+) \([^\n]*\) (#\d+ [^\n]*)\n", img)
    if not banner:
        raise SystemExit(f"{kernel}: no kernel version banner")
    release, version = banner.group(1).decode(), banner.group(2).decode()
    d = os.path.join(root, ".mos/proc")
    os.makedirs(os.path.join(d, "sys/kernel"), exist_ok=True)
    with open(os.path.join(d, "version"), "wb") as f:
        f.write(banner.group(0))
    with open(os.path.join(d, "uname"), "w") as f:  # read by the runtime's uname
        f.write(f"{release}\n{version}\n")
    with open(os.path.join(d, "sys/kernel/osrelease"), "w") as f:
        f.write(release + "\n")
    with open(os.path.join(d, "sys/kernel/version"), "w") as f:
        f.write(version + "\n")
    i = img.find(b"IKCFG_ST")  # CONFIG_IKCONFIG: the gzipped configuration
    j = img.find(b"IKCFG_ED", i)
    if i >= 0 and j > i:
        cfg = img[i + 8:j]
        gzip.decompress(cfg)  # a whole gzip stream
        with open(os.path.join(d, "config.gz"), "wb") as f:
            f.write(cfg)
    return release + (", with its configuration" if i >= 0 else "")


# The VM's own configuration, where the image's is for a device with a kernel
# and disks of its own.
VM_FSTAB = """# MultiOS VM fstab. The guest tree is the VM's disk: system, vendor, product
# and system_ext are in place (no logical partitions, no first-stage mounts),
# and /data is the tree's data/ (the runtime makes mounts succeed and change
# nothing). /data is listed unencrypted, as the VM's storage is the app's own
# private storage.
tmpfs  /data  tmpfs  nosuid,nodev,noatime  latemount
"""
VM_PROPS = {
    # The APEXes are flattened into /apex (flatten_apexes): apexd has nothing to
    # mount, and the framework reads /apex instead of asking apexd.
    "ro.apex.updatable": "false",
    # Shared memory (ashmem: fast message queues, SharedMemory, CursorWindow)
    # from memfd, as libcutils does when asked: there is no /dev/ashmem.
    "sys.use_memfd": "true",
    # No per-app view of /data: zygote's app data isolation (Android 11+)
    # mounts a tmpfs over /data/user and /data/user_de in each app's mount
    # namespace, then makes /data/user/0 there. The VM's processes share one
    # mount table (no mount namespaces) and its tmpfs mounts change nothing,
    # so the link already exists and zygote aborts the app. Android's own
    # switch for it (ProcessList).
    "persist.zygote.app_data_isolation": "false",
}
# Hardware the VM doesn't have, which the image's feature files declare:
# SystemConfig drops an unavailable-feature after reading them all, and the
# framework then starts nothing for it. Bluetooth: the emulator's HAL (btlinux)
# needs an HCI controller from the emulator (bt_vhci_forwarder), and without
# one the Bluetooth stack aborts at start and restarts, over and over.
VM_UNAVAILABLE_FEATURES = ("android.hardware.bluetooth", "android.hardware.bluetooth_le")
VM_FEATURES_FILE = "/vendor/etc/permissions/multios-vm.xml"
VM_PROPS_FILE = "/system/build.prop"  # where VM_PROPS no image file sets go
# The properties the emulator gives the guest at boot, which the VM's pipe
# server answers with (qemud boot-properties; the image's qemu-props sets
# them; docs/M3.md): the screen density (SurfaceFlinger, the framework) and
# no hardware keys, so the guest shows its navigation bar.
BOOT_PROPERTIES = {
    "qemu.sf.lcd_density": "420",
    "qemu.hw.mainkeys": "0",
}
BOOT_PROPERTIES_FILE = "/.mos/boot-properties"
LMK_PARAMS = "/sys/module/lowmemorykiller/parameters"
# The guest's tracefs: there, so what checks for it starts (the atrace HAL
# aborts without it), and empty: no events, nothing traced.
TRACEFS = "/sys/kernel/tracing"


def vm_config(root):
    """The VM fstab for every /vendor/etc/fstab.*, VM_PROPS (in the property
    files that set them, or added to VM_PROPS_FILE; init.rc's later
    sys.use_memfd too), the features it lacks, writable in-kernel low
    memory killer parameters (lmkd then records the framework's targets
    instead of exiting for want of memory pressure events: docs/M2b.md), an
    empty tracefs and the boot properties of the pipe server. Idempotent."""
    done = []
    for path in sorted(glob.glob(os.path.join(root, "vendor/etc/fstab.*"))):
        with open(path, "w") as f:
            f.write(VM_FSTAB)
        done.append("/" + os.path.relpath(path, root))
    seen = set()
    for path in sorted(glob.glob(os.path.join(root, "*/build.prop")) + glob.glob(os.path.join(root, "*/etc/build.prop"))
                       + glob.glob(os.path.join(root, "*/default.prop"))):
        with open(path) as f:
            lines = f.read().split("\n")
        changed = False
        for i, line in enumerate(lines):
            key = line.split("=", 1)[0].strip()
            if key in VM_PROPS:
                seen.add(key)
                if line != f"{key}={VM_PROPS[key]}":
                    lines[i] = f"{key}={VM_PROPS[key]}"
                    changed = True
        if changed:
            with open(path, "w") as f:
                f.write("\n".join(lines))
            done.append("/" + os.path.relpath(path, root))
    # init.rc turns memfd off again in post-fs-data (in case apps make ashmem
    # ioctls themselves); in the VM, without /dev/ashmem, memfd is all there is.
    rc = os.path.join(root, "system/etc/init/hw/init.rc")
    if os.path.isfile(rc):
        with open(rc) as f:
            text = f.read()
        new = re.sub(r"(?m)^(\s*setprop sys\.use_memfd )false$", r"\g<1>true", text)
        if new != text:
            with open(rc, "w") as f:
                f.write(new)
            done.append("/system/etc/init/hw/init.rc")
    missing = [k for k in VM_PROPS if k not in seen]
    if missing:
        with open(os.path.join(root, VM_PROPS_FILE.lstrip("/")), "a") as f:
            f.write("\n# MultiOS VM (tools/mkguest.py)\n" + "".join(f"{k}={VM_PROPS[k]}\n" for k in missing))
        done.append(VM_PROPS_FILE)
    bp = os.path.join(root, BOOT_PROPERTIES_FILE.lstrip("/"))
    os.makedirs(os.path.dirname(bp), exist_ok=True)
    with open(bp, "w") as f:
        f.write("# The VM's boot properties (tools/mkguest.py), sent over the goldfish pipe\n"
                + "".join(f"{k}={v}\n" for k, v in BOOT_PROPERTIES.items()))
    done.append(BOOT_PROPERTIES_FILE)
    lmk = os.path.join(root, LMK_PARAMS.lstrip("/"))
    os.makedirs(lmk, exist_ok=True)
    for name in ("minfree", "adj"):
        if not os.path.exists(os.path.join(lmk, name)):
            open(os.path.join(lmk, name), "w").close()
    done.append(LMK_PARAMS)
    os.makedirs(os.path.join(root, TRACEFS.lstrip("/"), "events"), exist_ok=True)
    done.append(TRACEFS)
    if os.path.isdir(os.path.join(root, os.path.dirname(VM_FEATURES_FILE).lstrip("/"))):
        with open(os.path.join(root, VM_FEATURES_FILE.lstrip("/")), "w") as f:
            f.write("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
                    "<!-- MultiOS VM (tools/mkguest.py): hardware the VM doesn't have -->\n<permissions>\n"
                    + "".join(f'    <unavailable-feature name="{n}" />\n' for n in VM_UNAVAILABLE_FEATURES)
                    + "</permissions>\n")
        done.append(VM_FEATURES_FILE)
    return done


# ---- selinuxfs ----------------------------------------------------------------
SELINUXFS = "/sys/fs/selinux"


# ---- properties before a boot -----------------------------------------------------
# A guest process run outside a VM (the M1 and M2 tests, linkerconfig before
# the first boot) has no init to serve properties. It still reads the build
# properties, as programs on a device always can: the tree's /dev/__properties__
# is a read-only property area with them, in bionic's single-file format (its
# prop_area: a trie of name segments, each level a binary tree). A boot empties
# /dev (runtime/owner.c) and the guest's init builds the real property area.
# (Android 12's linkerconfig stops without ro.vndk.version once an APEX has
# programs of its own.)
PROP_FILES = (  # init's order; a later file overrides an earlier one
    "/system/etc/prop.default", "/prop.default", "/system/build.prop", "/system_ext/etc/build.prop",
    "/vendor/default.prop", "/vendor/build.prop", "/vendor_dlkm/etc/build.prop", "/odm/etc/build.prop",
    "/product/etc/build.prop",
)
PROP_AREA_SIZE = 128 * 1024
PROP_VALUE_MAX = 92


def build_props(root):
    props = {}
    for g in PROP_FILES:
        path = os.path.join(root, g.lstrip("/"))
        if not os.path.isfile(path):
            continue
        with open(path, errors="replace") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    props[k.strip()] = v.strip()
    return props


def prop_area(props):
    """bionic's prop_area (libc/system_properties/prop_area.cpp) holding props,
    built as bionic's own add() would. Values of PROP_VALUE_MAX bytes or more
    (long ro. properties, which that format keeps apart) are left out."""
    data = bytearray(PROP_AREA_SIZE - 128)  # after the 128-byte header
    used = [20]  # the root: an empty prop_bt {namelen, prop, left, right, children, name}
    NAMELEN, PROP, LEFT, RIGHT, CHILDREN = range(5)

    def alloc(n):
        off, used[0] = used[0], used[0] + ((n + 3) & ~3)
        if used[0] > len(data):
            raise SystemExit("property area full")
        return off

    def get(off, field):
        return struct.unpack_from("<I", data, off + 4 * field)[0]

    def put(off, field, v):
        struct.pack_into("<I", data, off + 4 * field, v)

    def new_bt(seg):
        off = alloc(20 + len(seg) + 1)
        put(off, NAMELEN, len(seg))
        data[off + 20:off + 20 + len(seg)] = seg
        return off

    def cmp(a, b):  # bionic's cmp_prop_name: by length, then bytes
        return (len(a) > len(b)) - (len(a) < len(b)) or (a > b) - (a < b)

    for name, value in props.items():
        key, val = name.encode(), value.encode()
        segs = key.split(b".")
        if len(val) >= PROP_VALUE_MAX or not all(segs):
            continue
        cur = 0
        for seg in segs:  # find_property: down the levels
            if not get(cur, CHILDREN):
                put(cur, CHILDREN, new_bt(seg))
            node = get(cur, CHILDREN)
            while True:  # find_prop_bt: the level's binary tree
                c = cmp(seg, bytes(data[node + 20:node + 20 + get(node, NAMELEN)]))
                if c == 0:
                    break
                side = LEFT if c < 0 else RIGHT
                if not get(node, side):
                    put(node, side, new_bt(seg))
                node = get(node, side)
            cur = node
        if get(cur, PROP):
            continue
        info = alloc(4 + PROP_VALUE_MAX + len(key) + 1)  # prop_info {serial, value, name}
        struct.pack_into("<I", data, info, len(val) << 24)
        data[info + 4:info + 4 + len(val)] = val
        data[info + 4 + PROP_VALUE_MAX:info + 4 + PROP_VALUE_MAX + len(key)] = key
        put(cur, PROP, info)
    # header: bytes_used, serial, magic ("PROP"), version, reserved
    return struct.pack("<4I", used[0], 0, 0x504F5250, 0xFC6ED0AB) + bytes(112) + bytes(data)


def write_props(root, tree):
    """tree's /dev/__properties__: root's build properties (see above)."""
    path = os.path.join(tree, "dev", "__properties__")
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)  # left by a boot
    elif os.path.lexists(path):
        os.unlink(path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    props = build_props(root)
    with open(path, "wb") as f:
        f.write(prop_area(props))
    os.chmod(path, 0o444)
    return len(props)


def make_selinuxfs(root):
    """Write the guest's /sys/fs/selinux: SELinux present, permissive, allowing
    everything (the host app sandbox, not the guest's policy, is what isolates
    a VM). The runtime maps the guest's /sys/fs/selinux here and emulates the
    rest (runtime/intercept.c: the statfs magic, the `access` transaction
    file, writes). Class and permission numbers follow the guest's own policy
    the way the kernel numbers them: classes in `classorder`, a class's common
    permissions first."""
    cil = os.path.join(root, "system/etc/selinux/plat_sepolicy.cil")
    commons, classes, classcommon, order = {}, {}, {}, []
    with open(cil) as f:
        for line in f:
            m = re.match(r"\((common|class) (\S+) \(([^)]*)\)\)", line)
            if m:
                (commons if m[1] == "common" else classes)[m[2]] = m[3].split()
                continue
            m = re.match(r"\(classcommon (\S+) (\S+)\)", line)
            if m:
                classcommon[m[1]] = m[2]
                continue
            m = re.match(r"\(classorder \(([^)]*)\)\)", line)
            if m:
                order += [c for c in m[1].split() if c != "unordered"]
    if not order:
        raise SystemExit(f"{cil}: no classorder")
    top = os.path.join(root, SELINUXFS.lstrip("/"))
    shutil.rmtree(top, ignore_errors=True)
    os.makedirs(top)

    def put(rel, data):
        path = os.path.join(top, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data.encode() if isinstance(data, str) else data)

    # The status page libselinux maps: version 1, sequence (even: stable),
    # enforcing, policyload, deny_unknown.
    put("status", struct.pack("<5I", 1, 0, 0, 0, 0).ljust(4096, b"\0"))
    for name, value in (("enforce", "0"), ("deny_unknown", "0"), ("reject_unknown", "0"),
                        ("mls", "1"), ("policyvers", "33"), ("checkreqprot", "0")):
        put(name, value)
    for index, name in enumerate(order, 1):
        put(f"class/{name}/index", str(index))
        perms = commons.get(classcommon.get(name), []) + classes.get(name, [])
        os.makedirs(os.path.join(top, f"class/{name}/perms"), exist_ok=True)
        for value, perm in enumerate(perms, 1):
            put(f"class/{name}/perms/{perm}", str(value))
    return len(order)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("image")
    ap.add_argument("staging", help="full guest root (reused if it already holds a system/ dir)")
    ap.add_argument("--only", nargs="*", default=[], help="guest programs for a minimal tree")
    ap.add_argument("--out", help="where to write the minimal tree (with --only)")
    ap.add_argument("--kernel", help="the image's kernel (kernel-ranchu): the VM's kernel identity")
    ap.add_argument("--overlay", help="also write what the steps after staging wrote, as a tar.gz "
                    "(needs a new staging directory)")
    a = ap.parse_args()

    root = os.path.abspath(a.staging)
    staged = not os.path.isdir(os.path.join(root, "system", "bin"))
    if a.overlay and not staged:
        raise SystemExit("--overlay needs a new staging directory: " + root + " is staged already")
    if staged:
        os.makedirs(root, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=os.path.dirname(root)) as tmp:
            parts = extract_partitions(a.image, tmp)
            print("partitions:", ", ".join(sorted(parts)))
            rdump_root(parts.pop("system"), root)
            if not os.path.isdir(os.path.join(root, "system", "bin")):
                # Not system-as-root: the partition is /system itself.
                inner = os.path.join(root, "system")
                tmpd = root + ".sys"
                os.rename(root, tmpd)
                os.makedirs(root)
                os.rename(tmpd, inner)
            for name, img in parts.items():
                dest = os.path.join(root, name)
                if os.path.islink(dest):
                    os.unlink(dest)
                rdump_root(img, dest)
                os.unlink(img)
            print("apexes:", ", ".join(flatten_apexes(root, tmp)))
        print("relative symlinks:", relativize_symlinks(root))
    before = tree_state(root) if a.overlay else None
    print("selinuxfs classes:", make_selinuxfs(root))
    print("stand-ins:", ", ".join(install_standins(root)))
    print("kernel command line:", write_cmdline(root))
    if a.kernel:
        print("kernel:", write_kernel(root, a.kernel))
    print("VM configuration:", ", ".join(vm_config(root)))
    print("build properties before a boot:", write_props(root, root))
    if a.overlay:
        print("overlay:", write_overlay(root, before, a.overlay), "paths ->", a.overlay)

    if a.only:
        if not a.out:
            raise SystemExit("--only needs --out")
        out = os.path.abspath(a.out)
        files, links = closure(root, a.only)
        links |= program_links(root, files)
        for pat in MINIMAL_EXTRAS:
            for hp in glob.glob(os.path.join(root, pat.lstrip("/"))):
                if os.path.isfile(hp):
                    files.add("/" + os.path.relpath(hp, root))
        copy_subset(root, out, files, links)
        # The root's own links (/etc, /bin, /sdcard...), as programs name
        # those paths (libprocessgroup reads /etc/cgroups.json).
        for name in sorted(os.listdir(root)):
            if os.path.islink(os.path.join(root, name)) and not os.path.lexists(os.path.join(out, name)):
                os.symlink(os.readlink(os.path.join(root, name)), os.path.join(out, name))
        install_standins(out, {**{g: t for g, t in MINIMAL_STANDINS.items() if g not in files}, **MINIMAL_BPFLOADER})
        for g, keep in MINIMAL_SLIM.items():
            if g in files:
                slim_zip(os.path.join(root, g.lstrip("/")), os.path.join(out, g.lstrip("/")), keep)
        shutil.rmtree(os.path.join(out, SELINUXFS.lstrip("/")), ignore_errors=True)
        shutil.copytree(os.path.join(root, SELINUXFS.lstrip("/")), os.path.join(out, SELINUXFS.lstrip("/")))
        for d in MINIMAL_DIRS:
            os.makedirs(os.path.join(out, d.lstrip("/")), exist_ok=True)
        write_cmdline(out)
        if a.kernel:
            write_kernel(out, a.kernel)
        write_props(root, out)
        print(f"minimal tree: {len(files)} files, {len(links)} symlinks -> {out}")


if __name__ == "__main__":
    main()
