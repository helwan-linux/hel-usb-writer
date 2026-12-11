import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "HelwanUSBWriter"))
import helwan_usb_core as core, helwan_usb_helper as h
core.validate_device = lambda dv: {"size": 256*1024*1024, "path": dv, "type": "disk"}
sys.exit(h.main(sys.argv[1:]))
