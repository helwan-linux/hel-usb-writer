#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Helwan USB Writer - core logic (no GUI).

Used by:
  * helwan_usb_helper.py  -> runs as root (via pkexec) and does the real writing
  * helwan_usb_writer.py  -> GUI, only uses the read-only helpers (device list, ISO sniffing, ...)

Everything that touches a disk is defensive: the helper re-validates the
device itself and never trusts what the GUI sent.
"""
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import time

CHUNK = 4 * 1024 * 1024            # write / read block size
SYNC_EVERY = 64 * 1024 * 1024      # flush to the device every N bytes (honest progress)
TAIL_WIPE = 1024 * 1024            # zero the end of the disk (kills stale backup GPT)
PROGRESS_INTERVAL = 0.25           # seconds between progress events

BLKFLSBUF = 0x1261
BLKRRPART = 0x125F

# Mountpoints that mean "this is the system disk - never touch it".
SYSTEM_MOUNT_PREFIXES = (
    "/boot", "/usr", "/var", "/etc", "/home", "/opt", "/srv", "/nix",
    "/bin", "/sbin", "/lib", "/lib64", "/root", "/efi",
)


class CoreError(Exception):
    """Error with a stable machine readable code (the GUI translates it)."""

    def __init__(self, code, detail=""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class Cancelled(Exception):
    pass


# --------------------------------------------------------------------------
# small utils
# --------------------------------------------------------------------------
def human_size(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000.0


def human_time(seconds):
    seconds = int(max(0, seconds))
    m, s = divmod(seconds, 60)
    h, m = divmod(m, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


def _truthy(v):
    if isinstance(v, str):
        return v.strip().lower() in ("1", "true", "yes")
    return bool(v)


# --------------------------------------------------------------------------
# device discovery
# --------------------------------------------------------------------------
_LSBLK_COLS = "NAME,PATH,TYPE,SIZE,RO,RM,HOTPLUG,TRAN,MODEL,VENDOR,SERIAL,FSTYPE,LABEL"


def _run_lsblk(extra_col):
    cmd = ["lsblk", "-J", "-b", "-p", "-o", _LSBLK_COLS + "," + extra_col]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip() or "lsblk failed")
    return json.loads(out.stdout)


def lsblk_tree():
    """Return lsblk's top level device list (with children)."""
    try:
        data = _run_lsblk("MOUNTPOINTS")
    except Exception:
        data = _run_lsblk("MOUNTPOINT")      # old util-linux
    return data.get("blockdevices", [])


def _mountpoints(node):
    mps = node.get("mountpoints")
    if mps is None:
        mps = [node.get("mountpoint")]
    return [m for m in mps if m]


def _walk(node):
    yield node
    for c in node.get("children") or []:
        yield from _walk(c)


def tree_mountpoints(node):
    res = []
    for n in _walk(node):
        res.extend(_mountpoints(n))
    return res


def is_system_mount(mp):
    if mp == "/" or mp.startswith("[SWAP]") or mp == "[SWAP]":
        return True
    return any(mp == p or mp.startswith(p + "/") for p in SYSTEM_MOUNT_PREFIXES)


def _node_label(node):
    name = " ".join(x for x in (
        (node.get("vendor") or "").strip(),
        (node.get("model") or "").strip()) if x)
    return name or "USB Drive"


def describe(node):
    mounts = tree_mountpoints(node)
    labels = [n.get("label") for n in _walk(node) if n.get("label")]
    fstypes = [n.get("fstype") for n in _walk(node) if n.get("fstype")]
    return {
        "path": node.get("path") or node.get("name"),
        "size": int(node.get("size") or 0),
        "name": _node_label(node),
        "tran": node.get("tran") or "",
        "removable": _truthy(node.get("rm")),
        "hotplug": _truthy(node.get("hotplug")),
        "mounts": mounts,
        "labels": labels,
        "fstypes": fstypes,
        "partitions": max(0, sum(1 for _ in _walk(node)) - 1),
        "system": any(is_system_mount(m) for m in mounts),
    }


def _is_candidate(node):
    if node.get("type") != "disk":
        return False
    if int(node.get("size") or 0) <= 0:          # empty card-reader slot
        return False
    if _truthy(node.get("ro")):
        return False
    return (node.get("tran") == "usb"
            or _truthy(node.get("rm"))
            or _truthy(node.get("hotplug")))


def list_devices():
    """USB / removable disks that are safe to offer to the user."""
    devs = []
    for node in lsblk_tree():
        if _is_candidate(node):
            d = describe(node)
            if not d["system"]:
                devs.append(d)
    devs.sort(key=lambda d: d["path"])
    return devs


def device_label(d):
    s = f"{d['path']}  —  {human_size(d['size'])}  —  {d['name']}"
    if d["tran"]:
        s += f"  [{d['tran'].upper()}]"
    return s


# --------------------------------------------------------------------------
# ISO helpers
# --------------------------------------------------------------------------
def sniff_image(path):
    """
    Look at the file header. Returns a string describing what it looks like,
    or None when it does not look like a bootable image at all.
    """
    try:
        with open(path, "rb") as f:
            head = f.read(64 * 1024)   # the ISO9660 / UDF markers live below 36 KiB
    except OSError:
        return None
    if len(head) >= 0x8006 and head[0x8001:0x8006] == b"CD001":
        kind = "iso9660"
    elif len(head) >= 0x8006 and head[0x8001:0x8006] in (b"BEA01", b"NSR02", b"NSR03"):
        kind = "udf"
    else:
        kind = None
    hybrid = len(head) >= 512 and head[510:512] == b"\x55\xaa"
    gpt = len(head) >= 520 and head[512:520] == b"EFI PART"
    if kind and (hybrid or gpt):
        return kind + "+hybrid"
    if kind:
        return kind
    if hybrid or gpt:
        return "disk-image"
    return None


_HASH_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")


def find_expected_checksum(iso_path):
    """
    Look next to the ISO for a checksum file and return the matching sha256.
    Supports "<hash>  <file>", "SHA256 (<file>) = <hash>", and a lone hash.
    """
    d = os.path.dirname(os.path.abspath(iso_path))
    base = os.path.basename(iso_path)
    per_file = [base + ".sha256", base + ".sha256sum", os.path.splitext(base)[0] + ".sha256"]
    shared = ["SHA256SUMS", "sha256sums", "sha256sums.txt", "SHA256SUMS.txt", "sha256sum.txt"]
    for name in per_file + shared:
        p = os.path.join(d, name)
        try:
            if not os.path.isfile(p) or os.path.getsize(p) > 1024 * 1024:
                continue
            with open(p, "r", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for line in lines:
            m = _HASH_RE.search(line)
            if m and base in line:
                return m.group(1).lower()
        if name in per_file:                       # a file that only holds this ISO's hash
            hashes = [m.group(1) for m in map(_HASH_RE.search, lines) if m]
            if len(hashes) == 1:
                return hashes[0].lower()
    return None


def sha256_file(path, progress=None, cancel=None):
    h = hashlib.sha256()
    size = os.path.getsize(path)
    done = 0
    last = 0.0
    with open(path, "rb") as f:
        while True:
            if cancel is not None and cancel.is_set():
                raise Cancelled()
            chunk = f.read(CHUNK)
            if not chunk:
                break
            h.update(chunk)
            done += len(chunk)
            now = time.monotonic()
            if progress and now - last >= PROGRESS_INTERVAL:
                progress(done, size)
                last = now
    if progress:
        progress(size, size)
    return h.hexdigest()


# --------------------------------------------------------------------------
# privileged side
# --------------------------------------------------------------------------
_DEV_RE = re.compile(r"^/dev/[A-Za-z0-9._+-]+$")


def open_as_user(path, uid):
    """Open a file for reading with the privileges of `uid` (not root)."""
    import pwd
    if uid is None or os.geteuid() != 0 or uid == 0:
        return os.open(path, os.O_RDONLY)
    pw = pwd.getpwuid(uid)
    saved_groups = os.getgroups()
    try:
        os.setgroups(os.getgrouplist(pw.pw_name, pw.pw_gid))
        os.setegid(pw.pw_gid)
        os.seteuid(uid)
        try:
            return os.open(path, os.O_RDONLY)
        finally:
            os.seteuid(0)
            os.setegid(0)
    finally:
        os.setgroups(saved_groups)


def validate_device(device):
    """
    Authoritative check, run as root. Returns the lsblk node for `device`.
    Raises CoreError when the device must not be written to.
    """
    if not isinstance(device, str) or not _DEV_RE.match(device):
        raise CoreError("bad_device", str(device))
    real = os.path.realpath(device)
    try:
        st = os.stat(real)
    except OSError as e:
        raise CoreError("bad_device", str(e))
    if not stat.S_ISBLK(st.st_mode):
        raise CoreError("not_block", device)

    node = None
    for n in lsblk_tree():
        for sub in _walk(n):
            if os.path.realpath(sub.get("path") or "") == real:
                node = n if sub is n else None
                if node is None:
                    raise CoreError("not_disk", device)   # a partition, not a whole disk
                break
        if node is not None:
            break
    if node is None:
        raise CoreError("bad_device", device)
    if node.get("type") != "disk":
        raise CoreError("not_disk", device)
    if _truthy(node.get("ro")):
        raise CoreError("readonly", device)
    if any(is_system_mount(m) for m in tree_mountpoints(node)):
        raise CoreError("system_disk", device)
    if not (node.get("tran") == "usb" or _truthy(node.get("rm")) or _truthy(node.get("hotplug"))):
        raise CoreError("not_removable", device)
    if int(node.get("size") or 0) <= 0:
        raise CoreError("bad_device", "zero size")
    return node


def device_numbers(node):
    nums = set()
    for n in _walk(node):
        p = n.get("path")
        if p:
            try:
                nums.add(os.stat(p).st_rdev)
            except OSError:
                pass
    return nums


def unmount_all(node, emit=None):
    """Unmount every filesystem that lives on the device (deepest first)."""
    mounts = []
    for n in _walk(node):
        mounts.extend(_mountpoints(n))
    for mp in sorted(set(mounts), key=len, reverse=True):
        if emit:
            emit({"event": "log", "msg": f"umount {mp}"})
        r = subprocess.run(["umount", "--", mp], capture_output=True, text=True)
        if r.returncode != 0:
            raise CoreError("umount_failed", f"{mp}: {r.stderr.strip()}")


def _fdatasync_drop(fd):
    os.fsync(fd)
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
    except (AttributeError, OSError):
        pass


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        if n <= 0:
            raise CoreError("io_error", "short write")
        view = view[n:]


def _check_cancel(cancel):
    if cancel is not None and cancel.is_set():
        raise Cancelled()


def write_image(src_fd, dst_fd, total, emit, cancel=None, verify=True, dev_size=None):
    """
    Copy `total` bytes from src_fd to dst_fd, hashing on the way, then
    optionally read the data back from the device and compare.
    Returns {"sha256": ..., "verified": bool}.
    """
    # 1) wipe the tail so an old backup GPT cannot confuse firmware / the kernel
    if dev_size and dev_size - total >= TAIL_WIPE:
        os.lseek(dst_fd, dev_size - TAIL_WIPE, os.SEEK_SET)
        _write_all(dst_fd, bytes(TAIL_WIPE))
        os.fsync(dst_fd)
    os.lseek(dst_fd, 0, os.SEEK_SET)
    os.lseek(src_fd, 0, os.SEEK_SET)

    # 2) write
    emit({"event": "stage", "stage": "write"})
    h = hashlib.sha256()
    done = 0
    since_sync = 0
    start = last = time.monotonic()
    while done < total:
        _check_cancel(cancel)
        chunk = os.read(src_fd, min(CHUNK, total - done))
        if not chunk:
            raise CoreError("iso_changed", "image shrank while writing")
        _write_all(dst_fd, chunk)
        h.update(chunk)
        done += len(chunk)
        since_sync += len(chunk)
        if since_sync >= SYNC_EVERY:
            _fdatasync_drop(dst_fd)
            since_sync = 0
        now = time.monotonic()
        if now - last >= PROGRESS_INTERVAL:
            emit({"event": "progress", "stage": "write", "done": done, "total": total,
                  "speed": done / max(now - start, 1e-6)})
            last = now
    emit({"event": "stage", "stage": "flush"})
    _fdatasync_drop(dst_fd)
    emit({"event": "progress", "stage": "write", "done": total, "total": total,
          "speed": total / max(time.monotonic() - start, 1e-6)})
    digest = h.hexdigest()

    # 3) read back and compare
    verified = False
    if verify:
        try:
            fcntl.ioctl(dst_fd, BLKFLSBUF, 0)   # drop cached blocks so we really read the device
        except OSError:
            pass
        emit({"event": "stage", "stage": "verify"})
        os.lseek(dst_fd, 0, os.SEEK_SET)
        vh = hashlib.sha256()
        left = total
        vdone = 0
        start = last = time.monotonic()
        while left > 0:
            _check_cancel(cancel)
            chunk = os.read(dst_fd, min(CHUNK, left))
            if not chunk:
                raise CoreError("verify_failed", "device ended early")
            vh.update(chunk)
            left -= len(chunk)
            vdone += len(chunk)
            now = time.monotonic()
            if now - last >= PROGRESS_INTERVAL:
                emit({"event": "progress", "stage": "verify", "done": vdone, "total": total,
                      "speed": vdone / max(now - start, 1e-6)})
                last = now
        emit({"event": "progress", "stage": "verify", "done": total, "total": total, "speed": 0})
        if vh.hexdigest() != digest:
            raise CoreError("verify_failed", "checksum mismatch after write")
        verified = True
    return {"sha256": digest, "verified": verified}


def reread_partitions(device):
    """Ask the kernel to re-scan the partition table and wait for udev."""
    try:
        fd = os.open(device, os.O_RDONLY | os.O_NONBLOCK)
        try:
            fcntl.ioctl(fd, BLKRRPART)
        finally:
            os.close(fd)
    except OSError:
        pass
    for cmd in (["udevadm", "settle", "--timeout=10"], ["sync"]):
        try:
            subprocess.run(cmd, capture_output=True, timeout=30)
        except Exception:
            pass
