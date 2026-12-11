#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Helwan USB Writer - privileged helper.

Started by the GUI through pkexec:

    pkexec /usr/lib/helwan-usb-writer/helwan-usb-helper write --iso FILE --device /dev/sdX [--no-verify]

Talks to the GUI with one JSON object per line on stdout.
Listens on stdin: the line "cancel" (or EOF, e.g. the GUI died) aborts safely.

Exit codes: 0 ok, 1 error, 2 cancelled.
"""
import argparse
import json
import os
import signal
import stat
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import helwan_usb_core as core  # noqa: E402

_out_lock = threading.Lock()


def emit(obj):
    with _out_lock:
        sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
        sys.stdout.flush()


def _watch_stdin(cancel):
    try:
        for line in sys.stdin:
            if line.strip().lower() == "cancel":
                break
    except Exception:
        pass
    cancel.set()          # explicit cancel *or* EOF -> stop


def do_write(iso, device, verify, cancel):
    emit({"event": "stage", "stage": "validate"})
    node = core.validate_device(device)

    uid = None
    if os.geteuid() == 0 and os.environ.get("PKEXEC_UID", "").isdigit():
        uid = int(os.environ["PKEXEC_UID"])
    try:
        src_fd = core.open_as_user(iso, uid)
    except OSError as e:
        raise core.CoreError("iso_unreadable", f"{iso}: {e.strerror}")
    try:
        st = os.fstat(src_fd)
        if not stat.S_ISREG(st.st_mode):
            raise core.CoreError("iso_unreadable", "not a regular file")
        total = st.st_size
        if total <= 0:
            raise core.CoreError("iso_empty", iso)
        if st.st_dev in core.device_numbers(node):
            raise core.CoreError("iso_on_device", iso)
        dev_size = int(node.get("size") or 0)
        if total > dev_size:
            raise core.CoreError("too_small", f"{total} > {dev_size}")

        emit({"event": "stage", "stage": "unmount"})
        core.unmount_all(node, emit)

        dst_fd = None
        for _ in range(10):                         # udisks may briefly re-grab the device
            try:
                dst_fd = os.open(device, os.O_RDWR | os.O_EXCL)
                break
            except OSError as e:
                if e.errno == 16:                   # EBUSY
                    core.unmount_all(core.validate_device(device))
                    cancel.wait(0.5)
                    continue
                raise core.CoreError("io_error", f"{device}: {e.strerror}")
        if dst_fd is None:
            raise core.CoreError("busy", device)
        try:
            real_size = os.lseek(dst_fd, 0, os.SEEK_END)
            if total > real_size:
                raise core.CoreError("too_small", f"{total} > {real_size}")
            emit({"event": "stage", "stage": "prepare"})
            try:
                res = core.write_image(src_fd, dst_fd, total, emit, cancel,
                                       verify=verify, dev_size=real_size)
            except OSError as e:
                raise core.CoreError("io_error", e.strerror or str(e))
        finally:
            os.close(dst_fd)
    finally:
        os.close(src_fd)

    emit({"event": "stage", "stage": "finish"})
    core.reread_partitions(device)
    return res


def main(argv=None):
    p = argparse.ArgumentParser(prog="helwan-usb-helper")
    sub = p.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    w.add_argument("--iso", required=True)
    w.add_argument("--device", required=True)
    w.add_argument("--no-verify", action="store_true")
    args = p.parse_args(argv)

    cancel = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, lambda *_: cancel.set())
    threading.Thread(target=_watch_stdin, args=(cancel,), daemon=True).start()

    try:
        res = do_write(os.path.realpath(args.iso), args.device, not args.no_verify, cancel)
    except core.Cancelled:
        emit({"event": "cancelled"})
        return 2
    except core.CoreError as e:
        emit({"event": "error", "code": e.code, "detail": e.detail})
        return 1
    except Exception as e:                           # never leave the GUI hanging
        emit({"event": "error", "code": "unexpected", "detail": f"{type(e).__name__}: {e}"})
        return 1
    emit({"event": "done", **res})
    return 0


if __name__ == "__main__":
    sys.exit(main())
