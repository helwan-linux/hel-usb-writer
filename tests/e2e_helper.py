import json, os, subprocess, sys, tempfile, time, hashlib
SRC = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "HelwanUSBWriter"))
d = tempfile.mkdtemp()
iso = f"{d}/big.iso"; dev = f"{d}/dev.img"
with open(iso, "wb") as f: f.write(os.urandom(300*1024*1024))
with open(dev, "wb") as f: f.truncate(512*1024*1024)
# harness: patch only the *device lookup* so a plain file can stand in for a disk
harness = f"""
import sys, os
sys.path.insert(0, {SRC!r})
import helwan_usb_core as core, helwan_usb_helper as h
core.validate_device = lambda dv: {{"size": 512*1024*1024, "path": dv, "type": "disk"}}
sys.exit(h.main(["write","--iso",{iso!r},"--device",{dev!r}] + sys.argv[1:]))
"""
open(f"{d}/harness.py","w").write(harness)

def run(extra=(), cancel_after=None):
    p = subprocess.Popen([sys.executable, "-I", f"{d}/harness.py", *extra], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    evs = []; sent = False
    for line in p.stdout:
        e = json.loads(line); evs.append(e)
        if cancel_after and not sent and e["event"]=="progress" and e["done"] > cancel_after:
            p.stdin.write("cancel\n"); p.stdin.flush(); sent = True
    p.wait(); return p.returncode, evs

rc, evs = run()
print("normal rc", rc, [e.get("stage") for e in evs if e["event"]=="stage"], evs[-1]["event"], evs[-1].get("verified"))
want = hashlib.sha256(open(iso,"rb").read()).hexdigest()
assert rc == 0 and evs[-1]["sha256"] == want and evs[-1]["verified"]
assert open(dev,"rb").read(300*1024*1024) == open(iso,"rb").read()
print("progress events:", sum(e["event"]=="progress" for e in evs))

rc, evs = run(cancel_after=60*1024*1024)
print("cancel rc", rc, evs[-1])
assert rc == 2 and evs[-1]["event"] == "cancelled"

rc, evs = run(["--no-verify"])
print("noverify rc", rc, evs[-1]["event"], evs[-1]["verified"]); assert rc == 0 and evs[-1]["verified"] is False

# EOF on stdin (GUI died) must also abort
p = subprocess.Popen([sys.executable, "-I", f"{d}/harness.py"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
p.stdin.close(); out = p.stdout.read(); p.wait(); print("eof rc", p.returncode, out.strip().splitlines()[-1])
assert p.returncode == 2

# real validation (unpatched) must refuse these
for target in ["/dev/loop0", "/dev/zram0", "/dev/null", "/etc/passwd", "/dev/../etc/x", "sda"]:
    p = subprocess.run([sys.executable, "-I", f"{SRC}/helwan_usb_helper.py", "write", "--iso", iso, "--device", target],
                       stdin=subprocess.PIPE, capture_output=True, text=True)
    last = p.stdout.strip().splitlines()[-1] if p.stdout.strip() else p.stderr.strip()[-80:]
    print(f"{target:16} rc={p.returncode}", last)
    assert p.returncode != 0
print("ALL OK")
