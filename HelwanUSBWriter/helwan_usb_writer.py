#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""
Helwan USB ISO Writer
Write ISO / disk images to USB drives - safely, with checksum and read-back verification.

The GUI never touches the disk itself. The actual work is done by a small
privileged helper (helwan-usb-helper) started through pkexec.
"""
import json
import locale
import os
import shutil
import sys
import threading
import time

_HERE = os.path.dirname(os.path.realpath(__file__))
for _p in ("/usr/lib/helwan-usb-writer", _HERE):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)

import helwan_usb_core as core  # noqa: E402

from PyQt5.QtCore import QProcess, QThread, QTimer, Qt, pyqtSignal  # noqa: E402
from PyQt5.QtGui import QIcon, QImageReader, QPixmap  # noqa: E402
from PyQt5.QtWidgets import (  # noqa: E402
    QApplication, QCheckBox, QComboBox, QFileDialog, QFrame, QHBoxLayout, QLabel,
    QLineEdit, QMessageBox, QProgressBar, QPushButton, QTextEdit, QVBoxLayout, QWidget,
)

APP_NAME = "Helwan USB ISO Writer"
VERSION = "2.0"
BIG_DRIVE = 256 * 1000 ** 3

# --------------------------------------------------------------------------
# translations
# --------------------------------------------------------------------------
TR = {
    "en": {
        "title": APP_NAME,
        "step1": "1. Select image",
        "step2": "2. Select USB drive",
        "no_iso": "No image selected  (you can also drop a file here)",
        "choose_iso": "Select ISO image…",
        "file_filter": "Disk images (*.iso *.img);;All files (*)",
        "sha_expected": "Expected SHA-256 (optional):",
        "sha_placeholder": "Paste the checksum published by the download page",
        "sha_btn": "Check SHA-256",
        "sha_computing": "Computing SHA-256…  {pct}%",
        "sha_ok": "✔ Checksum matches",
        "sha_bad": "✘ CHECKSUM DOES NOT MATCH – the file is corrupted or tampered with",
        "sha_value": "SHA-256: {h}",
        "sha_found": "Checksum file found next to the image and loaded.",
        "refresh": "🔄 Refresh",
        "no_usb": "No USB drives detected",
        "dev_info": "{n} partition(s){mounted}{labels}",
        "dev_mounted": " · mounted: {m}",
        "dev_labels": " · {l}",
        "opt_verify": "Verify after writing (recommended)",
        "opt_eject": "Eject the drive when finished",
        "write": "🔥 Write to USB",
        "cancel": "✖ Cancel",
        "log": "Activity log:",
        "ready": "Ready.",
        "warn_title": "Final warning",
        "warn_body": "This will PERMANENTLY ERASE everything on:\n\n{dev}\n{info}\n\nImage: {iso} ({isosize})\n{extra}\nContinue?",
        "warn_big": "\n⚠ This drive is very large ({size}). Make sure it is really the one you want.\n",
        "warn_unknown": "\n⚠ This file does not look like a bootable disk image.\n",
        "need_iso": "Please select an image first.",
        "need_dev": "Please select a USB drive first.",
        "iso_missing": "The selected image no longer exists.",
        "iso_too_big": "The image ({iso}) is larger than the drive ({dev}).",
        "sha_block": "The image does NOT match the checksum you entered. Writing was blocked.",
        "st_validate": "Checking the drive…",
        "st_unmount": "Unmounting the drive…",
        "st_prepare": "Preparing…",
        "st_write": "Writing",
        "st_flush": "Flushing buffers to the drive…",
        "st_verify": "Verifying",
        "st_finish": "Finishing…",
        "eta": "{done} / {total} · {speed}/s · {eta} left",
        "done_title": "Done",
        "done_ok": "The image was written and verified successfully.\nYou can remove the drive.",
        "done_noverify": "The image was written (not verified).\nYou can remove the drive.",
        "ejected": "The drive was ejected.",
        "cancelled": "Cancelled. The drive may now be unusable until you write an image to it again.",
        "auth_denied": "Authorization was cancelled or denied.",
        "no_pkexec": "pkexec (polkit) was not found. Please install polkit.",
        "no_helper": "The helper program was not found. Please reinstall the application.",
        "failed": "Failed",
        "closing": "A write is in progress. Cancel it first.",
        "e_bad_device": "Invalid device: {d}",
        "e_not_block": "{d} is not a block device.",
        "e_not_disk": "{d} is a partition. Select the whole drive.",
        "e_readonly": "The drive is read-only (write-protect switch?).",
        "e_system_disk": "Refused: this drive holds your running system.",
        "e_not_removable": "Refused: this is not a USB / removable drive.",
        "e_too_small": "The image is larger than the drive.",
        "e_iso_unreadable": "Cannot read the image: {d}",
        "e_iso_empty": "The image file is empty.",
        "e_iso_on_device": "The image is stored on the drive you selected.",
        "e_iso_changed": "The image file changed while writing.",
        "e_umount_failed": "Could not unmount the drive: {d}",
        "e_busy": "The drive is busy (used by another program).",
        "e_io_error": "Write error: {d}. The drive may be failing.",
        "e_verify_failed": "VERIFICATION FAILED – what is on the drive differs from the image. Try another drive or port.",
        "e_unexpected": "Unexpected error: {d}",
        "lang": "العربية",
        "ex_unit": "",
    },
    "ar": {
        "title": "هلوان لكتابة ISO على USB",
        "step1": "١. اختر ملف الصورة",
        "step2": "٢. اختر فلاشة USB",
        "no_iso": "لم يتم اختيار ملف  (ممكن تسحب الملف وتسيبه هنا)",
        "choose_iso": "اختيار ملف ISO…",
        "file_filter": "صور الأقراص (*.iso *.img);;كل الملفات (*)",
        "sha_expected": "SHA-256 المتوقع (اختياري):",
        "sha_placeholder": "الصق الـ checksum المنشور في صفحة التحميل",
        "sha_btn": "فحص SHA-256",
        "sha_computing": "جاري حساب SHA-256…  {pct}%",
        "sha_ok": "✔ الـ checksum مطابق",
        "sha_bad": "✘ الـ checksum غير مطابق – الملف تالف أو معدّل",
        "sha_value": "SHA-256: {h}",
        "sha_found": "تم العثور على ملف checksum بجوار الصورة وتحميله.",
        "refresh": "🔄 تحديث",
        "no_usb": "لا توجد فلاشات USB",
        "dev_info": "{n} قسم{mounted}{labels}",
        "dev_mounted": " · مركّب على: {m}",
        "dev_labels": " · {l}",
        "opt_verify": "تحقق من الكتابة بعد الانتهاء (موصى به)",
        "opt_eject": "إخراج الفلاشة بأمان عند الانتهاء",
        "write": "🔥 اكتب على الفلاشة",
        "cancel": "✖ إلغاء",
        "log": "سجل العمليات:",
        "ready": "جاهز.",
        "warn_title": "تحذير أخير",
        "warn_body": "سيتم مسح كل شيء على الجهاز التالي نهائياً:\n\n{dev}\n{info}\n\nالصورة: {iso} ({isosize})\n{extra}\nهل تريد المتابعة؟",
        "warn_big": "\n⚠ هذا الجهاز كبير جداً ({size}). تأكد إنه فعلاً الجهاز المطلوب.\n",
        "warn_unknown": "\n⚠ الملف ده مش شكله صورة قرص قابلة للإقلاع.\n",
        "need_iso": "اختر ملف الصورة أولاً.",
        "need_dev": "اختر فلاشة USB أولاً.",
        "iso_missing": "ملف الصورة المختار لم يعد موجوداً.",
        "iso_too_big": "حجم الصورة ({iso}) أكبر من الفلاشة ({dev}).",
        "sha_block": "الصورة لا تطابق الـ checksum المُدخل. تم منع الكتابة.",
        "st_validate": "فحص الجهاز…",
        "st_unmount": "فك ربط الجهاز…",
        "st_prepare": "تجهيز…",
        "st_write": "جاري الكتابة",
        "st_flush": "تفريغ البيانات للفلاشة…",
        "st_verify": "جاري التحقق",
        "st_finish": "إنهاء…",
        "eta": "{done} / {total} · {speed}/ث · باقي {eta}",
        "done_title": "تم",
        "done_ok": "تمت كتابة الصورة والتحقق منها بنجاح.\nيمكنك سحب الفلاشة.",
        "done_noverify": "تمت كتابة الصورة (بدون تحقق).\nيمكنك سحب الفلاشة.",
        "ejected": "تم إخراج الفلاشة.",
        "cancelled": "تم الإلغاء. الفلاشة ممكن ما تشتغلش لحد ما تكتب عليها صورة تاني.",
        "auth_denied": "تم إلغاء أو رفض الصلاحية.",
        "no_pkexec": "pkexec (polkit) غير موجود. ثبّت polkit.",
        "no_helper": "برنامج المساعد غير موجود. أعد تثبيت التطبيق.",
        "failed": "فشل",
        "closing": "الكتابة شغالة. ألغِها الأول.",
        "e_bad_device": "جهاز غير صالح: {d}",
        "e_not_block": "{d} ليس جهاز تخزين.",
        "e_not_disk": "{d} قسم وليس جهاز كامل. اختر الفلاشة نفسها.",
        "e_readonly": "الفلاشة للقراءة فقط (فيه سويتش حماية؟).",
        "e_system_disk": "مرفوض: الجهاز ده عليه النظام الشغال حالياً.",
        "e_not_removable": "مرفوض: ده مش جهاز USB / قابل للإزالة.",
        "e_too_small": "الصورة أكبر من الفلاشة.",
        "e_iso_unreadable": "تعذر قراءة الصورة: {d}",
        "e_iso_empty": "ملف الصورة فارغ.",
        "e_iso_on_device": "ملف الصورة موجود على نفس الفلاشة المختارة.",
        "e_iso_changed": "ملف الصورة اتغيّر أثناء الكتابة.",
        "e_umount_failed": "تعذر فك ربط الجهاز: {d}",
        "e_busy": "الجهاز مشغول (بيستخدمه برنامج تاني).",
        "e_io_error": "خطأ في الكتابة: {d}. ممكن الفلاشة بايظة.",
        "e_verify_failed": "فشل التحقق – اللي على الفلاشة مختلف عن الصورة. جرب فلاشة أو منفذ تاني.",
        "e_unexpected": "خطأ غير متوقع: {d}",
        "lang": "English",
        "ex_unit": "",
    },
}


def detect_lang():
    for var in ("HELWAN_USB_LANG",):
        v = os.environ.get(var)
        if v in TR:
            return v
    try:
        loc = locale.getlocale()[0] or os.environ.get("LANG", "")
    except Exception:
        loc = os.environ.get("LANG", "")
    return "ar" if str(loc).lower().startswith("ar") else "en"


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def find_helper():
    for p in ("/usr/lib/helwan-usb-writer/helwan-usb-helper",
              os.path.join(_HERE, "helwan_usb_helper.py")):
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
    p = os.path.join(_HERE, "helwan_usb_helper.py")
    return p if os.path.isfile(p) else None


def load_icon_pixmap(size):
    names = [
        os.path.join(_HERE, "icons", "helwan-usb-256.png"),
        "/usr/share/icons/hicolor/256x256/apps/helwan-usb-writer.png",
        "/usr/share/pixmaps/helwan-usb.png",
        os.path.join(_HERE, "helwan-usb.png"),
    ]
    for p in names:
        if os.path.exists(p):
            r = QImageReader(p)
            r.setScaledSize(r.size().scaled(size, size, Qt.KeepAspectRatio))  # never decode 2048px
            img = r.read()
            if not img.isNull():
                return QPixmap.fromImage(img)
    return None


class ScanThread(QThread):
    found = pyqtSignal(list)

    def run(self):
        try:
            self.found.emit(core.list_devices())
        except Exception:
            self.found.emit([])


class HashThread(QThread):
    progress = pyqtSignal(int)
    finished_hash = pyqtSignal(str, str)      # path, hexdigest ('' on error/cancel)

    def __init__(self, path):
        super().__init__()
        self.path = path
        self.cancel = threading.Event()

    def run(self):
        last = [-1]

        def prog(done, total):
            pct = int(done * 100 / total) if total else 100
            if pct != last[0]:
                last[0] = pct
                self.progress.emit(pct)
        try:
            digest = core.sha256_file(self.path, prog, self.cancel)
        except Exception:
            digest = ""
        self.finished_hash.emit(self.path, digest)


# --------------------------------------------------------------------------
# main window
# --------------------------------------------------------------------------
class USBIsoWriter(QWidget):
    IDLE, HASHING, WRITING = range(3)

    def __init__(self, iso_arg=None):
        super().__init__()
        self.lang = detect_lang()
        self.state = self.IDLE
        self.iso_path = None
        self.iso_kind = None
        self.sha_done = None            # computed digest for current iso
        self.devices = []
        self.process = None
        self._buf = ""
        self._cancel_requested = False
        self._last_event = None
        self._helper_result = None
        self._write_dev = None
        self._verify = True
        self._after_hash = None
        self.hash_thread = None
        self.scan_thread = None
        self.setAcceptDrops(True)
        self.resize(640, 640)

        self._build_ui()
        self.apply_language()

        self.scan_timer = QTimer(self)
        self.scan_timer.timeout.connect(self.refresh_devices)
        self.scan_timer.start(2500)
        self.refresh_devices()
        if iso_arg and os.path.isfile(iso_arg):
            self.set_iso(iso_arg)

    # ---- UI -------------------------------------------------------------
    def _build_ui(self):
        root = QVBoxLayout(self)

        top = QHBoxLayout()
        self.logo = QLabel()
        pm = load_icon_pixmap(80)
        if pm:
            self.logo.setPixmap(pm)
            ic = load_icon_pixmap(64)
            self.setWindowIcon(QIcon(ic))
        else:
            self.logo.setText("💿")
            self.logo.setStyleSheet("font-size: 40px;")
        top.addStretch(1)
        top.addWidget(self.logo)
        top.addStretch(1)
        self.lang_btn = QPushButton()
        self.lang_btn.setFlat(True)
        self.lang_btn.clicked.connect(self.toggle_language)
        top.addWidget(self.lang_btn, 0, Qt.AlignTop)
        root.addLayout(top)

        self.step1 = QLabel()
        self.iso_label = QLabel()
        self.iso_label.setWordWrap(True)
        self.iso_label.setFrameShape(QFrame.StyledPanel)
        self.iso_label.setMargin(6)
        self.choose_btn = QPushButton()
        self.choose_btn.clicked.connect(self.choose_iso)

        self.sha_label = QLabel()
        self.sha_edit = QLineEdit()
        self.sha_edit.setLayoutDirection(Qt.LeftToRight)
        self.sha_edit.textChanged.connect(self.on_sha_edit)
        self.sha_btn = QPushButton()
        self.sha_btn.clicked.connect(self.start_hash)
        sha_row = QHBoxLayout()
        sha_row.addWidget(self.sha_edit, 1)
        sha_row.addWidget(self.sha_btn)
        self.sha_status = QLabel()
        self.sha_status.setWordWrap(True)
        self.sha_status.setTextInteractionFlags(Qt.TextSelectableByMouse)

        self.step2 = QLabel()
        self.device_combo = QComboBox()
        self.device_combo.currentIndexChanged.connect(self.update_dev_info)
        self.refresh_btn = QPushButton()
        self.refresh_btn.clicked.connect(self.refresh_devices)
        dev_row = QHBoxLayout()
        dev_row.addWidget(self.device_combo, 4)
        dev_row.addWidget(self.refresh_btn, 1)
        self.dev_info = QLabel()
        self.dev_info.setWordWrap(True)
        self.dev_info.setStyleSheet("color: #666;")

        self.verify_cb = QCheckBox()
        self.verify_cb.setChecked(True)
        self.eject_cb = QCheckBox()
        self.eject_cb.setChecked(False)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1000)
        self.progress.setValue(0)
        self.status = QLabel()
        self.status.setWordWrap(True)

        self.write_btn = QPushButton()
        self.write_btn.setMinimumHeight(40)
        self.write_btn.setStyleSheet(
            "QPushButton{background:#d32f2f;color:white;font-weight:bold;padding:8px;}"
            "QPushButton:disabled{background:#999;color:#eee;}")
        self.write_btn.clicked.connect(self.on_write_clicked)

        self.log_label = QLabel()
        self.log = QTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumHeight(130)

        for w in (self.step1, self.iso_label, self.choose_btn, self.sha_label):
            root.addWidget(w)
        root.addLayout(sha_row)
        root.addWidget(self.sha_status)
        root.addSpacing(6)
        root.addWidget(self.step2)
        root.addLayout(dev_row)
        root.addWidget(self.dev_info)
        root.addWidget(self.verify_cb)
        root.addWidget(self.eject_cb)
        root.addSpacing(6)
        root.addWidget(self.progress)
        root.addWidget(self.status)
        root.addWidget(self.write_btn)
        root.addWidget(self.log_label)
        root.addWidget(self.log)

    def t(self, key, **kw):
        s = TR[self.lang].get(key) or TR["en"].get(key, key)
        return s.format(**kw) if kw else s

    def apply_language(self):
        self.setLayoutDirection(Qt.RightToLeft if self.lang == "ar" else Qt.LeftToRight)
        self.setWindowTitle(self.t("title"))
        self.lang_btn.setText(self.t("lang"))
        self.step1.setText(f"<b>{self.t('step1')}</b>")
        self.step2.setText(f"<b>{self.t('step2')}</b>")
        self.choose_btn.setText(self.t("choose_iso"))
        self.sha_label.setText(self.t("sha_expected"))
        self.sha_edit.setPlaceholderText(self.t("sha_placeholder"))
        self.sha_btn.setText(self.t("sha_btn"))
        self.refresh_btn.setText(self.t("refresh"))
        self.verify_cb.setText(self.t("opt_verify"))
        self.eject_cb.setText(self.t("opt_eject"))
        self.log_label.setText(f"<b>{self.t('log')}</b>")
        self.iso_label.setText(self.iso_text())
        if self.state == self.IDLE:
            self.status.setText(self.t("ready"))
        self.fill_devices(self.devices, keep=True)
        self.update_sha_status()
        self.update_ui()

    def toggle_language(self):
        self.lang = "en" if self.lang == "ar" else "ar"
        self.apply_language()

    def iso_text(self):
        if not self.iso_path:
            return self.t("no_iso")
        try:
            sz = core.human_size(os.path.getsize(self.iso_path))
        except OSError:
            sz = "?"
        return f"{os.path.basename(self.iso_path)}  —  {sz}"

    def log_line(self, text):
        self.log.append(f"[{time.strftime('%H:%M:%S')}] {text}")

    # ---- drag & drop ----------------------------------------------------
    def dragEnterEvent(self, e):
        if self.state == self.IDLE and e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e):
        for u in e.mimeData().urls():
            p = u.toLocalFile()
            if os.path.isfile(p):
                self.set_iso(p)
                break

    # ---- image selection -----------------------------------------------
    def choose_iso(self):
        start = os.path.dirname(self.iso_path) if self.iso_path else os.path.expanduser("~")
        path, _ = QFileDialog.getOpenFileName(self, self.t("choose_iso"), start, self.t("file_filter"))
        if path:
            self.set_iso(path)

    def set_iso(self, path):
        self.stop_hash()
        self.iso_path = path
        self.iso_kind = core.sniff_image(path)
        self.sha_done = None
        self.iso_label.setText(self.iso_text())
        self.log_line(f"{os.path.basename(path)}  [{self.iso_kind or '?'}]")
        found = core.find_expected_checksum(path)
        self.sha_edit.blockSignals(True)
        self.sha_edit.setText(found or "")
        self.sha_edit.blockSignals(False)
        if found:
            self.log_line(self.t("sha_found"))
            self.start_hash()
        self.update_sha_status()
        self.update_ui()

    # ---- checksum -------------------------------------------------------
    def expected(self):
        s = self.sha_edit.text().strip().lower()
        return s if len(s) == 64 and all(c in "0123456789abcdef" for c in s) else ""

    def on_sha_edit(self, _):
        self.update_sha_status()
        self.update_ui()

    def update_sha_status(self):
        exp, got = self.expected(), self.sha_done
        if self.state == self.HASHING:
            return
        if got is None:
            self.sha_status.setText("")
        elif exp and got == exp:
            self.sha_status.setText(f"<span style='color:#2e7d32'><b>{self.t('sha_ok')}</b></span><br>"
                                    f"<small>{self.t('sha_value', h=got)}</small>")
        elif exp:
            self.sha_status.setText(f"<span style='color:#c62828'><b>{self.t('sha_bad')}</b></span><br>"
                                    f"<small>{self.t('sha_value', h=got)}</small>")
        else:
            self.sha_status.setText(f"<small>{self.t('sha_value', h=got)}</small>")

    def start_hash(self, after=None):
        if self.state != self.IDLE or not self.iso_path or not os.path.isfile(self.iso_path):
            return
        self.state = self.HASHING
        self._after_hash = after if callable(after) else None
        self.progress.setValue(0)
        self.sha_status.setText(self.t("sha_computing", pct=0))
        th = HashThread(self.iso_path)
        self.hash_thread = th
        th.progress.connect(lambda pct, t=th: t is self.hash_thread and self.on_hash_progress(pct))
        th.finished_hash.connect(lambda p, d, t=th: self.on_hash_done(t, p, d))
        th.start()
        self.update_ui()

    def stop_hash(self):
        if self.hash_thread and self.hash_thread.isRunning():
            self.hash_thread.cancel.set()
            self.hash_thread.wait(5000)
        self.hash_thread = None
        if self.state == self.HASHING:
            self.state = self.IDLE
            self.progress.setValue(0)

    def on_hash_progress(self, pct):
        self.progress.setValue(pct * 10)
        self.sha_status.setText(self.t("sha_computing", pct=pct))

    def on_hash_done(self, thread, path, digest):
        if thread is not self.hash_thread:
            return                                   # stale result from a previous image
        self.state = self.IDLE
        self.progress.setValue(0)
        after, self._after_hash = self._after_hash, None
        if digest and path == self.iso_path:
            self.sha_done = digest
            self.log_line(f"SHA-256 {digest}")
            if self.expected():
                self.log_line(self.t("sha_ok") if digest == self.expected() else self.t("sha_bad"))
        self.update_sha_status()
        self.update_ui()
        if after and digest:
            after()

    # ---- devices --------------------------------------------------------
    def refresh_devices(self):
        if self.state == self.WRITING:
            return
        if self.scan_thread and self.scan_thread.isRunning():
            return
        self.scan_thread = ScanThread()
        self.scan_thread.found.connect(self.on_scan)
        self.scan_thread.start()

    def on_scan(self, devs):
        if self.state == self.WRITING:
            return
        if [d["path"] + str(d["size"]) + "".join(d["mounts"]) for d in devs] == \
           [d["path"] + str(d["size"]) + "".join(d["mounts"]) for d in self.devices] and self.device_combo.count():
            return
        self.fill_devices(devs)

    def fill_devices(self, devs, keep=True):
        prev = self.current_device()
        prev_path = prev["path"] if prev else None
        self.devices = devs
        self.device_combo.blockSignals(True)
        self.device_combo.clear()
        if not devs:
            self.device_combo.addItem(self.t("no_usb"))
        else:
            for d in devs:
                self.device_combo.addItem(core.device_label(d), d["path"])
            if keep and prev_path:
                i = self.device_combo.findData(prev_path)
                if i >= 0:
                    self.device_combo.setCurrentIndex(i)
        self.device_combo.blockSignals(False)
        self.update_dev_info()
        self.update_ui()

    def current_device(self):
        i = self.device_combo.currentIndex()
        if self.devices and 0 <= i < len(self.devices):
            return self.devices[i]
        return None

    def dev_info_text(self, d):
        mounted = self.t("dev_mounted", m=", ".join(d["mounts"])) if d["mounts"] else ""
        labels = self.t("dev_labels", l=", ".join(d["labels"])) if d["labels"] else ""
        return self.t("dev_info", n=d["partitions"], mounted=mounted, labels=labels)

    def update_dev_info(self, *_):
        d = self.current_device()
        self.dev_info.setText(self.dev_info_text(d) if d else "")
        self.update_ui()

    # ---- state / buttons -------------------------------------------------
    def update_ui(self):
        idle = self.state == self.IDLE
        writing = self.state == self.WRITING
        self.choose_btn.setEnabled(idle)
        self.sha_edit.setEnabled(idle)
        self.sha_btn.setEnabled(idle and bool(self.iso_path))
        self.device_combo.setEnabled(idle)
        self.refresh_btn.setEnabled(idle)
        self.verify_cb.setEnabled(idle)
        self.eject_cb.setEnabled(idle)
        self.lang_btn.setEnabled(True)
        if writing:
            self.write_btn.setText(self.t("cancel"))
            self.write_btn.setEnabled(not self._cancel_requested)
        else:
            self.write_btn.setText(self.t("write"))
            self.write_btn.setEnabled(idle and bool(self.iso_path) and self.current_device() is not None)

    def on_write_clicked(self):
        if self.state == self.WRITING:
            self.request_cancel()
        else:
            self.write_iso()

    # ---- write ----------------------------------------------------------
    def warn(self, text):
        QMessageBox.warning(self, self.t("warn_title"), text)

    def write_iso(self):
        if not self.iso_path:
            return self.warn(self.t("need_iso"))
        d = self.current_device()
        if not d:
            return self.warn(self.t("need_dev"))
        if not os.path.isfile(self.iso_path):
            return self.warn(self.t("iso_missing"))
        isosize = os.path.getsize(self.iso_path)
        if isosize > d["size"]:
            return self.warn(self.t("iso_too_big", iso=core.human_size(isosize), dev=core.human_size(d["size"])))
        exp = self.expected()
        if exp:
            if self.sha_done is None:                # hash first, then come back here
                return self.start_hash(after=self.write_iso)
            if self.sha_done != exp:
                return self.warn(self.t("sha_block"))

        extra = ""
        if d["size"] >= BIG_DRIVE:
            extra += self.t("warn_big", size=core.human_size(d["size"]))
        if not self.iso_kind:
            extra += self.t("warn_unknown")
        box = QMessageBox(QMessageBox.Critical, self.t("warn_title"), self.t(
            "warn_body", dev=core.device_label(d), info=self.dev_info_text(d),
            iso=os.path.basename(self.iso_path), isosize=core.human_size(isosize), extra=extra), parent=self)
        yes = box.addButton(QMessageBox.Yes)
        no = box.addButton(QMessageBox.No)
        box.setDefaultButton(no)
        box.exec_()
        if box.clickedButton() is yes:
            self.start_writing(d["path"])

    def start_writing(self, device):
        helper = find_helper()
        if not helper:
            return self.warn(self.t("no_helper"))
        if not shutil.which("pkexec"):
            return self.warn(self.t("no_pkexec"))
        self.scan_timer.stop()
        self.state = self.WRITING
        self._cancel_requested = False
        self._buf = ""
        self._last_event = None
        self._helper_result = None
        self._write_dev = device
        self._verify = self.verify_cb.isChecked()
        self.progress.setValue(0)
        self.status.setText(self.t("st_validate"))
        self.log_line(f"→ {device}  ←  {os.path.basename(self.iso_path)}")

        args = [helper, "write", "--iso", self.iso_path, "--device", device]
        if not self._verify:
            args.append("--no-verify")
        self.process = QProcess(self)
        self.process.setProcessChannelMode(QProcess.SeparateChannels)
        self.process.readyReadStandardOutput.connect(self.on_helper_output)
        self.process.finished.connect(self.on_helper_finished)
        self.process.errorOccurred.connect(self.on_helper_error)
        self.process.start("pkexec", args)
        self.update_ui()

    def request_cancel(self):
        if self.process and self.state == self.WRITING and not self._cancel_requested:
            self._cancel_requested = True
            self.process.write(b"cancel\n")
            self.log_line(self.t("cancel"))
            self.update_ui()

    def on_helper_output(self):
        self._buf += bytes(self.process.readAllStandardOutput()).decode("utf-8", "replace")
        while "\n" in self._buf:
            line, self._buf = self._buf.split("\n", 1)
            line = line.strip()
            if not line:
                continue
            try:
                self.handle_event(json.loads(line))
            except ValueError:
                self.log_line(line)

    def handle_event(self, ev):
        kind = ev.get("event")
        self._last_event = ev if kind in ("done", "error", "cancelled") else self._last_event
        if kind == "stage":
            st = ev["stage"]
            self.status.setText(self.t("st_" + st))
            self.log_line(self.t("st_" + st))
        elif kind == "progress":
            done, total, speed = ev["done"], max(ev["total"], 1), ev.get("speed", 0)
            frac = done / total
            if self._verify:
                overall = frac / 2 if ev["stage"] == "write" else 0.5 + frac / 2
            else:
                overall = frac
            self.progress.setValue(int(overall * 1000))
            eta = core.human_time((total - done) / speed) if speed > 0 else "--:--"
            label = self.t("st_" + ev["stage"])
            self.status.setText(f"{label}  {frac * 100:.0f}%\n" + self.t(
                "eta", done=core.human_size(done), total=core.human_size(total),
                speed=core.human_size(speed), eta=eta))
        elif kind == "log":
            self.log_line(ev.get("msg", ""))
        elif kind == "done":
            self._helper_result = ev

    def error_text(self, ev):
        code = ev.get("code", "unexpected")
        key = "e_" + code
        if key not in TR["en"]:
            key, ev = "e_unexpected", {"detail": f"{code} {ev.get('detail', '')}"}
        return self.t(key, d=ev.get("detail", ""))

    def on_helper_error(self, err):
        if err == QProcess.FailedToStart:
            self.finish_ui()
            self.log_line("❌ " + self.t("no_pkexec"))
            self.status.setText(self.t("no_pkexec"))
            QMessageBox.critical(self, self.t("failed"), self.t("no_pkexec"))

    def on_helper_finished(self, code, _status):
        self.on_helper_output()
        ev = self._last_event or {}
        device = self._write_dev
        self.finish_ui()
        if code == 0 and ev.get("event") == "done":
            self.progress.setValue(1000)
            verified = ev.get("verified", False)
            msg = self.t("done_ok" if verified else "done_noverify")
            self.log_line("✔ " + msg.replace("\n", " "))
            self.status.setText("✔ " + msg.split("\n")[0])
            if self.eject_cb.isChecked() and self.eject(device):
                self.log_line(self.t("ejected"))
                msg += "\n" + self.t("ejected")
            QMessageBox.information(self, self.t("done_title"), msg)
            QTimer.singleShot(1500, self.refresh_devices)
        elif ev.get("event") == "cancelled" or (self._cancel_requested and code != 0):
            self.progress.setValue(0)
            self.log_line("⚠ " + self.t("cancelled"))
            self.status.setText(self.t("cancelled"))
        elif ev.get("event") == "error":
            self.progress.setValue(0)
            msg = self.error_text(ev)
            self.log_line("❌ " + msg)
            self.status.setText("❌ " + msg)
            QMessageBox.critical(self, self.t("failed"), msg)
        else:
            self.progress.setValue(0)
            msg = self.t("auth_denied") if code in (126, 127) else self.t("e_unexpected", d=f"exit {code}")
            err = bytes(self.process.readAllStandardError()).decode("utf-8", "replace").strip()
            if err and code not in (126, 127):
                self.log_line(err[-300:])
            self.log_line("❌ " + msg)
            self.status.setText("❌ " + msg)
            if code not in (126, 127):
                QMessageBox.critical(self, self.t("failed"), msg)

    def finish_ui(self):
        self.state = self.IDLE
        self._cancel_requested = False
        self.scan_timer.start(2500)
        self.update_ui()

    def eject(self, device):
        for cmd in (["udisksctl", "power-off", "-b", device], ["eject", device]):
            if shutil.which(cmd[0]):
                p = QProcess(self)
                p.start(cmd[0], cmd[1:])
                if p.waitForFinished(15000) and p.exitCode() == 0:
                    return True
        return False

    # ---- window ---------------------------------------------------------
    def closeEvent(self, e):
        if self.state == self.WRITING:
            e.ignore()
            self.status.setText(self.t("closing"))
            QMessageBox.information(self, self.t("warn_title"), self.t("closing"))
            return
        self.stop_hash()
        if self.scan_thread and self.scan_thread.isRunning():
            self.scan_thread.wait(3000)
        e.accept()


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setApplicationName("helwan-usb-writer")
    app.setDesktopFileName("helwan-usb-writer")
    iso = next((a for a in sys.argv[1:] if not a.startswith("-")), None)
    w = USBIsoWriter(iso)
    w.show()
    return app.exec_()


if __name__ == "__main__":
    sys.exit(main())
