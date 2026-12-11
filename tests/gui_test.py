import os, sys, time, hashlib, tempfile
os.environ["QT_QPA_PLATFORM"] = "offscreen"
HERE = os.path.dirname(os.path.abspath(__file__))
os.environ["PATH"] = os.path.join(HERE, "bin") + ":" + os.environ["PATH"]
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "HelwanUSBWriter"))
from PyQt5.QtWidgets import QApplication, QMessageBox
from PyQt5.QtCore import QTimer
import helwan_usb_writer as g
import helwan_usb_core as core

d = tempfile.mkdtemp()
iso = f"{d}/test.iso"; dev = f"{d}/fakeusb.img"
b = bytearray(os.urandom(120*1024*1024)); b[0x8001:0x8006]=b"CD001"; b[510:512]=b"\x55\xaa"
open(iso,"wb").write(b)
open(dev,"wb").truncate(256*1024*1024)
h = hashlib.sha256(b).hexdigest()
open(f"{d}/SHA256SUMS","w").write(f"{h}  test.iso\n")

fake = [{"path": dev, "size": 256*1024*1024, "name": "Fake USB", "tran":"usb", "removable":True, "hotplug":True,
         "mounts": [], "labels": ["TEST"], "fstypes": ["vfat"], "partitions": 1, "system": False}]
core.list_devices = lambda: fake

app = QApplication([])
shown = []
# auto-answer dialogs
orig_exec = QMessageBox.exec_
def auto_exec(self):
    shown.append((self.windowTitle(), self.text()))
    for b_ in self.buttons():
        if self.standardButton(b_) == QMessageBox.Yes: self.setProperty("c", 1); self._yes = b_
    self.clickedButton = lambda: getattr(self, "_yes", None)
    return 0
QMessageBox.exec_ = auto_exec
QMessageBox.information = staticmethod(lambda p, t, m: shown.append((t, m)))
QMessageBox.critical = staticmethod(lambda p, t, m: shown.append((t, m)))
QMessageBox.warning = staticmethod(lambda p, t, m: shown.append((t, m)))

def pump(cond, timeout=60):
    t0 = time.time()
    while not cond() and time.time() - t0 < timeout:
        app.processEvents(); time.sleep(0.02)
    assert cond(), "timeout"

w = g.USBIsoWriter(iso); w.show()
pump(lambda: w.devices)                         # device scan thread
assert w.current_device()["path"] == dev
pump(lambda: w.sha_done is not None)            # auto hash because SHA256SUMS found
assert w.sha_done == h and w.expected() == h, "auto checksum"
print("sha ok:", w.sha_status.text()[:60].replace("<span style='color:#2e7d32'>",""))
assert w.write_btn.isEnabled()
w.grab().save(os.path.join(tempfile.gettempdir(), "shot_en.png"))

# ---- write
w.write_btn.click()
pump(lambda: w.state == w.WRITING, 10)
assert not w.eject_cb.isEnabled()
pump(lambda: w.state == w.IDLE)
print("dialogs:", [(t, m[:50]) for t, m in shown])
assert open(dev,"rb").read(len(b)) == bytes(b), "device content"
assert w.progress.value() == 1000 and shown[-1][0] == "Done"
print("write+verify OK")

# ---- cancel flow
shown.clear(); w.verify_cb.setChecked(False)
open(dev,"wb").truncate(256*1024*1024)
w.write_btn.click()
pump(lambda: w.state == w.WRITING, 10)
w.request_cancel()
pump(lambda: w.state == w.IDLE)
print("cancel status:", w.status.text()); assert "Cancelled" in w.status.text()

# ---- bad checksum blocks write
shown.clear(); w.sha_edit.setText("0"*64)
pump(lambda: True)
w.sha_done = h; w.write_iso()
print("blocked:", shown[-1]); assert "does NOT match" in shown[-1][1]

# ---- Arabic / RTL
w.toggle_language(); app.processEvents()
assert w.layoutDirection() == 1 and "اكتب" in w.write_btn.text()
w.sha_edit.setText(h); app.processEvents()
w.grab().save(os.path.join(tempfile.gettempdir(), "shot_ar.png"))

# ---- close protection
w.toggle_language(); w.state = w.WRITING
ev = type("E", (), {"ignored": False, "ignore": lambda s: setattr(s, "ignored", True), "accept": lambda s: None})()
w.closeEvent(ev); assert ev.ignored; w.state = w.IDLE
print("GUI ALL OK")
