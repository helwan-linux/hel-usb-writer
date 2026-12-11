# Helwan USB ISO Writer · هلوان لكتابة ISO على USB

Write ISO / disk images to USB drives **safely** — with SHA-256 checking and read-back verification.
Part of [Helwan Linux](https://github.com/helwan-linux). English and Arabic (RTL) interface, picked from your locale.

اكتب صور ISO على فلاشات USB **بأمان**، مع فحص الـ SHA-256 والتحقق من البيانات بعد الكتابة. الواجهة بالعربي والإنجليزي.

## Features

- **Only USB / removable drives are listed.** Disks that hold your running system (`/`, `/boot`, `/home`, swap …) are never offered, and the privileged helper re-checks this itself.
- **Automatic drive detection** — plug in a drive and it appears; no need to press Refresh.
- **SHA-256 check** — paste the published checksum, or let the app find `SHA256SUMS` / `<image>.sha256` next to the image. A mismatching image is *blocked*, not just flagged.
- **Read-back verification** — after writing, the data is read back from the drive and compared with the image.
- **Real progress** — percentage, speed and time left; the drive is flushed regularly so the bar reflects what is really on the stick.
- **Cancel at any time**, even though the writer runs as root. Closing the window during a write is blocked.
- **Clean writes** — unmounts the drive, takes an exclusive lock on it, wipes the stale backup partition table at the end of the disk, flushes, re-reads the partition table and optionally ejects.
- Drag & drop an image onto the window, or open one with *Open with* (`helwan-usb-writer file.iso`).
- Clear error messages (read-only drive, image too big, drive busy, I/O error, verification failed …).

## Install

Arch / Helwan Linux:

```bash
makepkg -si
```

Dependencies: `python`, `python-pyqt5`, `util-linux`, `polkit` (optional: `udisks2` for ejecting).

## Run from the source tree

```bash
python3 HelwanUSBWriter/helwan_usb_writer.py [image.iso]
```

You will get the normal polkit password prompt when you press **Write**.

## How it works

```
GUI (your user)  ──pkexec──►  helwan-usb-helper (root)
   lsblk, SHA-256                validate device → open image *as you* → unmount
   progress / cancel  ◄── JSON ─ open drive exclusively → write → fsync → verify
```

- The GUI never writes to a disk. The helper is installed in a root-owned directory and authorised by a dedicated polkit action (`com.helwan.usbwriter.write`).
- The helper trusts nothing the GUI sends: it re-validates the device (whole disk, not read-only, USB/removable, not a system disk, large enough, image not stored on it) and opens the image with *your* permissions, so it cannot be used to read files you cannot read.
- Cancel = a line on the helper's stdin. If the GUI dies, stdin closes and the write stops by itself.

## Notes

- Hybrid Linux ISOs (Helwan, Arch, Ubuntu, Fedora, …) work by raw write. **Windows ISOs usually do not boot when written raw** — use a Windows-specific tool for those.
- Cancelling a write leaves the drive with a partial image; write an image again to make it usable.
- A "verification failed" message almost always means a bad drive, cable or USB port.

## Development

```bash
python3 -I tests/test_core.py     # unit tests (no root, no hardware)
python3 tests/e2e_helper.py       # helper as a real subprocess: write, verify, cancel, rejects
python3 tests/gui_test.py         # GUI driven offscreen with a fake pkexec (needs PyQt5)
```

Files in `HelwanUSBWriter/`:

| File | Role |
| :--- | :--- |
| `helwan_usb_writer.py` | GUI (PyQt5) |
| `helwan_usb_helper.py` | root helper, started through pkexec |
| `helwan_usb_core.py` | device discovery, validation, write + verify logic |
| `com.helwan.usbwriter.policy` | polkit action |
| `helwan-usb-writer.desktop`, `icons/` | launcher and icons |

See [CONTRIBUTING.md](CONTRIBUTING.md). License: MIT.
