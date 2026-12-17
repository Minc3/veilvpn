#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-1.6.1}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DESKTOP_DIR="$ROOT_DIR/desktop"
OUT_DIR="${OUT_DIR:-$ROOT_DIR/dist/v${VERSION}}"

WINTUN_VERSION="0.14.1"
WINTUN_URL="https://www.wintun.net/builds/wintun-${WINTUN_VERSION}.zip"
WINTUN_SHA256="07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"

mkdir -p "$OUT_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "==> Running Go tests with race detector & building Linux/Windows binaries (v${VERSION})..."
if command -v go >/dev/null 2>&1; then
  (
    cd "$DESKTOP_DIR"
    go test -race ./...
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$TMP_DIR/veilvpn" ./cmd/veilvpn
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o "$TMP_DIR/VeilVPN.exe" ./cmd/veilvpn
  )
else
  docker run --rm \
    --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e GOCACHE=/tmp/gocache -e GOPATH=/go \
    -v "$HOME/go:/go" \
    -v "$ROOT_DIR:/work" \
    -v "$TMP_DIR:/out" \
    -w /work/desktop \
    golang:1.27.4 \
    sh -c 'go test -race ./... && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/veilvpn ./cmd/veilvpn && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o /out/VeilVPN.exe ./cmd/veilvpn'
fi

echo "==> Packaging Ubuntu/Debian .deb..."
DEB_ROOT="$TMP_DIR/deb"
mkdir -p \
  "$DEB_ROOT/DEBIAN" \
  "$DEB_ROOT/usr/bin" \
  "$DEB_ROOT/usr/share/applications" \
  "$DEB_ROOT/usr/share/icons/hicolor/scalable/apps" \
  "$DEB_ROOT/usr/share/polkit-1/actions"

install -m 0755 "$TMP_DIR/veilvpn" "$DEB_ROOT/usr/bin/veilvpn"
install -m 0755 "$DESKTOP_DIR/packaging/linux/veilvpn-gui" "$DEB_ROOT/usr/bin/veilvpn-gui"
install -m 0644 "$DESKTOP_DIR/packaging/linux/veilvpn.desktop" "$DEB_ROOT/usr/share/applications/veilvpn.desktop"
install -m 0644 "$DESKTOP_DIR/internal/ui/web/icon.svg" "$DEB_ROOT/usr/share/icons/hicolor/scalable/apps/veilvpn.svg"
install -m 0644 "$DESKTOP_DIR/packaging/linux/com.veilvpn.desktop.policy" "$DEB_ROOT/usr/share/polkit-1/actions/com.veilvpn.desktop.policy"

INSTALLED_KB="$(du -sk "$DEB_ROOT/usr" | awk '{print $1}')"
cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: veilvpn
Version: ${VERSION}
Section: net
Priority: optional
Architecture: amd64
Installed-Size: ${INSTALLED_KB}
Depends: iproute2
Recommends: nftables, policykit-1 | pkexec, network-manager
Maintainer: VeilVPN <https://github.com/Minc3/veilvpn>
Homepage: https://github.com/Minc3/veilvpn
Description: VeilVPN Desktop — WireGuard & HTTPS/443 Stealth VPN
 Native desktop VPN application supporting both WireGuard and VeilTLS
 (HTTPS/443 key-authenticated stealth VPN) with Port-Based Routing
 (e.g. route SSH port 22 over VPN), IP/CIDR split tunneling, DNS routing,
 Trusted Wi-Fi auto-pause/auto-switch, and portable config export/import.
EOF

cat > "$DEB_ROOT/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t -f /usr/share/icons/hicolor || true
fi
EOF
chmod 0755 "$DEB_ROOT/DEBIAN/postinst"

dpkg-deb --build --root-owner-group "$DEB_ROOT" "$OUT_DIR/VeilVPN-v${VERSION}-linux-amd64.deb"

echo "==> Packaging portable Linux tar.gz..."
LINUX_TAR_DIR="$TMP_DIR/VeilVPN-v${VERSION}-linux-amd64"
mkdir -p "$LINUX_TAR_DIR"
install -m 0755 "$TMP_DIR/veilvpn" "$LINUX_TAR_DIR/veilvpn"
install -m 0644 "$DESKTOP_DIR/internal/ui/web/icon.svg" "$LINUX_TAR_DIR/veilvpn.svg"
tar -czf "$OUT_DIR/VeilVPN-v${VERSION}-linux-amd64.tar.gz" -C "$TMP_DIR" "VeilVPN-v${VERSION}-linux-amd64"

echo "==> Downloading & verifying official Wintun ${WINTUN_VERSION}..."
curl -4fsSL "$WINTUN_URL" -o "$TMP_DIR/wintun.zip"
echo "${WINTUN_SHA256}  $TMP_DIR/wintun.zip" | sha256sum -c -

echo "==> Packaging Windows amd64 ZIP..."
WIN_DIR="$TMP_DIR/VeilVPN-v${VERSION}-windows-amd64"
mkdir -p "$WIN_DIR"
install -m 0755 "$TMP_DIR/VeilVPN.exe" "$WIN_DIR/VeilVPN.exe"
install -m 0644 "$DESKTOP_DIR/packaging/windows/Start-VeilVPN-Admin.bat" "$WIN_DIR/Start-VeilVPN-Admin.bat"
install -m 0644 "$DESKTOP_DIR/packaging/windows/README-Windows.txt" "$WIN_DIR/README-Windows.txt"
python3 - "$TMP_DIR/wintun.zip" "$WIN_DIR/wintun.dll" "$OUT_DIR/VeilVPN-v${VERSION}-windows-amd64.zip" "$WIN_DIR" <<'PY'
import os, sys, zipfile
wintun_zip, wintun_out, out_zip, win_dir = sys.argv[1:5]
with zipfile.ZipFile(wintun_zip, "r") as zf:
    with zf.open("wintun/bin/amd64/wintun.dll") as src, open(wintun_out, "wb") as dst:
        dst.write(src.read())

base_name = os.path.basename(win_dir)
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as out:
    for fname in sorted(os.listdir(win_dir)):
        fpath = os.path.join(win_dir, fname)
        out.write(fpath, os.path.join(base_name, fname))
PY

echo "==> Built desktop release artifacts in $OUT_DIR:"
ls -lh "$OUT_DIR"
