import hashlib, os, sys, threading, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "HelwanUSBWriter"))
import helwan_usb_core as core

def mk(path, size, seed=1):
    import random
    r = random.Random(seed)
    with open(path, "wb") as f:
        left = size
        while left:
            n = min(left, 1<<20); f.write(r.randbytes(n)); left -= n

class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.iso = os.path.join(self.d, "a.iso"); mk(self.iso, 10*1024*1024 + 123)
        self.dev = os.path.join(self.d, "dev.img")
        with open(self.dev, "wb") as f: f.truncate(32*1024*1024)
        self.ev = []
    def run_write(self, cancel=None, verify=True):
        s = os.open(self.iso, os.O_RDONLY); t = os.open(self.dev, os.O_RDWR)
        try:
            return core.write_image(s, t, os.path.getsize(self.iso), self.ev.append, cancel, verify, 32*1024*1024)
        finally:
            os.close(s); os.close(t)
    def test_write_and_verify(self):
        r = self.run_write()
        want = hashlib.sha256(open(self.iso,"rb").read()).hexdigest()
        self.assertEqual(r["sha256"], want); self.assertTrue(r["verified"])
        n = os.path.getsize(self.iso)
        self.assertEqual(open(self.dev,"rb").read(n), open(self.iso,"rb").read())
        self.assertEqual(os.path.getsize(self.dev), 32*1024*1024)
        stages = [e["stage"] for e in self.ev if e["event"]=="stage"]
        self.assertEqual(stages, ["write","flush","verify"])
        self.assertTrue(any(e["event"]=="progress" and e["done"]==e["total"] for e in self.ev))
    def test_tail_wiped(self):
        with open(self.dev,"r+b") as f: f.seek(-4096,2); f.write(b"\xff"*4096)
        self.run_write()
        with open(self.dev,"rb") as f: f.seek(-4096,2); self.assertEqual(f.read(), bytes(4096))
    def test_cancel(self):
        c = threading.Event(); c.set()
        with self.assertRaises(core.Cancelled): self.run_write(c)
    def test_verify_detects_corruption(self):
        s = os.open(self.iso, os.O_RDONLY); t = os.open(self.dev, os.O_RDWR)
        real_read = os.read; state = {"n":0, "armed":False}
        def evil(fd, n):
            b = real_read(fd, n)
            if fd == t and state["armed"] and state["n"] == 0:
                state["n"] = 1; b = bytes([b[0]^1]) + b[1:]
            return b
        orig_ioctl = core.fcntl.ioctl
        core.fcntl.ioctl = lambda *a, **k: (state.__setitem__("armed", True), 0)[1]  # verify phase starts after flush
        core.os.read = evil
        try:
            with self.assertRaises(core.CoreError) as cm:
                core.write_image(s, t, os.path.getsize(self.iso), self.ev.append, None, True, 32*1024*1024)
            self.assertEqual(cm.exception.code, "verify_failed")
        finally:
            core.os.read = real_read; core.fcntl.ioctl = orig_ioctl; os.close(s); os.close(t)
    def test_sniff(self):
        p = os.path.join(self.d, "x.iso")
        b = bytearray(40000); b[0x8001:0x8006] = b"CD001"; b[510:512] = b"\x55\xaa"
        open(p,"wb").write(b); self.assertEqual(core.sniff_image(p), "iso9660+hybrid")
        open(p,"wb").write(bytes(40000)); self.assertIsNone(core.sniff_image(p))
        open(p,"wb").write(b"abc"); self.assertIsNone(core.sniff_image(p))
    def test_checksum_find(self):
        h = hashlib.sha256(b"x").hexdigest()
        open(os.path.join(self.d,"SHA256SUMS"),"w").write(f"{'0'*64}  other.iso\n{h} *a.iso\n")
        self.assertEqual(core.find_expected_checksum(self.iso), h)
        os.remove(os.path.join(self.d,"SHA256SUMS"))
        self.assertIsNone(core.find_expected_checksum(self.iso))
        open(self.iso+".sha256","w").write(h.upper()+"\n")
        self.assertEqual(core.find_expected_checksum(self.iso), h)
    def test_device_filter(self):
        tree = [
         {"name":"/dev/sda","path":"/dev/sda","type":"disk","size":500,"ro":False,"rm":False,"hotplug":False,"tran":"sata","children":[{"path":"/dev/sda1","type":"part","size":1,"mountpoints":["/"]}]},
         {"name":"/dev/sdb","path":"/dev/sdb","type":"disk","size":32,"ro":False,"rm":True,"hotplug":True,"tran":"usb","vendor":"SanDisk ","model":"Ultra","children":[{"path":"/dev/sdb1","type":"part","size":1,"mountpoints":["/run/media/u/X"]}]},
         {"name":"/dev/sdc","path":"/dev/sdc","type":"disk","size":16,"ro":False,"rm":True,"hotplug":True,"tran":"usb","children":[{"path":"/dev/sdc1","type":"part","size":1,"mountpoints":["/home/data"]}]},
         {"name":"/dev/sdd","path":"/dev/sdd","type":"disk","size":0,"ro":False,"rm":True,"hotplug":True,"tran":"usb"},
         {"name":"/dev/mmcblk0","path":"/dev/mmcblk0","type":"disk","size":8,"ro":"0","rm":"1","hotplug":"0","tran":None},
         {"name":"/dev/sde","path":"/dev/sde","type":"disk","size":8,"ro":True,"rm":True,"hotplug":True,"tran":"usb"},
         {"name":"/dev/loop0","path":"/dev/loop0","type":"loop","size":8,"ro":False,"rm":False,"hotplug":False},
        ]
        core.lsblk_tree = lambda: tree
        paths = [d["path"] for d in core.list_devices()]
        self.assertEqual(paths, ["/dev/mmcblk0", "/dev/sdb"])
if __name__ == "__main__": unittest.main(verbosity=2)
