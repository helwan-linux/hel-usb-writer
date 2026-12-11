# Maintainer: Saeed Badreldin <your.email@example.com>
pkgname=hel-usb-writer
pkgver=2.0
pkgrel=1
pkgdesc="Safe USB ISO writer with SHA-256 check and read-back verification (Helwan Linux)"
arch=('any')
url="https://github.com/helwan-linux/$pkgname"
license=('MIT')
depends=('python' 'python-pyqt5' 'util-linux' 'polkit')
optdepends=('udisks2: eject the drive when finished')
source=("$pkgname-$pkgver.tar.gz::https://github.com/helwan-linux/$pkgname/archive/main.tar.gz")
sha256sums=('SKIP')   # replace with a tagged release + real checksum before publishing

check() {
  cd "$srcdir/$pkgname-main"
  python -I tests/test_core.py
}

package() {
  cd "$srcdir/$pkgname-main"
  local src=HelwanUSBWriter
  local lib="$pkgdir/usr/lib/helwan-usb-writer"

  # code (root-owned directory: the privileged helper is only ever loaded from here)
  install -Dm644 "$src/helwan_usb_core.py"   "$lib/helwan_usb_core.py"
  install -Dm755 "$src/helwan_usb_helper.py" "$lib/helwan-usb-helper"
  install -Dm755 "$src/helwan_usb_writer.py" "$lib/helwan_usb_writer.py"
  # the helper imports helwan_usb_core from its own directory
  install -d "$pkgdir/usr/bin"
  ln -s /usr/lib/helwan-usb-writer/helwan_usb_writer.py "$pkgdir/usr/bin/helwan-usb-writer"
  ln -s /usr/lib/helwan-usb-writer/helwan_usb_writer.py "$pkgdir/usr/bin/helwan_usb_writer.py"  # old name

  # polkit action for the helper
  install -Dm644 "$src/com.helwan.usbwriter.policy" \
    "$pkgdir/usr/share/polkit-1/actions/com.helwan.usbwriter.policy"

  # desktop entry + icons
  install -Dm644 "$src/helwan-usb-writer.desktop" \
    "$pkgdir/usr/share/applications/helwan-usb-writer.desktop"
  for s in 32 48 64 128 256 512; do
    install -Dm644 "$src/icons/helwan-usb-$s.png" \
      "$pkgdir/usr/share/icons/hicolor/${s}x${s}/apps/helwan-usb-writer.png"
  done
  install -Dm644 "$src/icons/helwan-usb-256.png" "$pkgdir/usr/share/pixmaps/helwan-usb.png"

  install -Dm644 README.md "$pkgdir/usr/share/doc/$pkgname/README.md"
  install -Dm644 LICENSE   "$pkgdir/usr/share/licenses/$pkgname/LICENSE"
}
