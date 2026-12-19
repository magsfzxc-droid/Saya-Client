#!/usr/bin/env bash
# Builds release binaries and packs a portable Linux x86_64 tarball; also
# builds a .deb package when dpkg-deb is available.
# Usage: scripts/build-release-linux.sh
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
version=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n1)
dist=$ROOT/dist
stage=$dist/Saya-linux

cargo build --release --manifest-path "$ROOT/Cargo.toml" -p saya-cli -p saya-tui -p sayad

rm -rf "$stage"
mkdir -p "$stage/packaging/systemd"
install -m 0755 "$ROOT/target/release/saya" "$stage/saya"
install -m 0755 "$ROOT/target/release/saya-tui" "$stage/saya-tui"
install -m 0755 "$ROOT/target/release/sayad" "$stage/sayad"
install -m 0755 "$ROOT/scripts/start-sayad.sh" "$stage/start-sayad.sh"
install -m 0644 "$ROOT/README.md" "$ROOT/LICENSE" "$stage/"
install -m 0644 "$ROOT/packaging/systemd/saya-daemon@.service" "$stage/packaging/systemd/"
install -m 0644 "$ROOT/packaging/saya-tui.desktop" "$stage/packaging/"
tar -C "$dist" -czf "$dist/Saya-Client-linux-x64.tar.gz" Saya-linux
echo "Packed: $dist/Saya-Client-linux-x64.tar.gz"

if command -v dpkg-deb >/dev/null 2>&1; then
    deb=$dist/deb/saya-client
    rm -rf "$dist/deb"
    mkdir -p "$deb/DEBIAN" "$deb/usr/bin" "$deb/usr/lib/systemd/system" \
        "$deb/usr/share/applications" "$deb/usr/share/doc/saya-client"
    install -m 0755 "$ROOT/target/release/saya" "$deb/usr/bin/saya"
    install -m 0755 "$ROOT/target/release/saya-tui" "$deb/usr/bin/saya-tui"
    install -m 0755 "$ROOT/target/release/sayad" "$deb/usr/bin/sayad"
    sed 's|/usr/local/bin/sayad|/usr/bin/sayad|' \
        "$ROOT/packaging/systemd/saya-daemon@.service" \
        > "$deb/usr/lib/systemd/system/saya-daemon@.service"
    install -m 0644 "$ROOT/packaging/saya-tui.desktop" "$deb/usr/share/applications/saya-tui.desktop"
    install -m 0644 "$ROOT/README.md" "$ROOT/LICENSE" "$deb/usr/share/doc/saya-client/"
    cat > "$deb/DEBIAN/control" <<EOF
Package: saya-client
Version: $version
Architecture: amd64
Maintainer: magsfzxc-droid <magsfzxc-droid@users.noreply.github.com>
Depends: libc6 (>= 2.34), iproute2
Recommends: gsettings-desktop-schemas, libglib2.0-bin
Section: net
Priority: optional
Description: Tor Expert Bundle based proxy/VPN client with TUI, CLI and daemon
 Runs the official Tor Expert Bundle and adds local proxy, TUN, split
 tunneling, WireGuard and Shadowsocks inbound modes.
 Homepage: https://github.com/magsfzxc-droid/Saya-Client
EOF
    dpkg-deb --root-owner-group --build "$deb" "$dist/saya-client_${version}_amd64.deb"
    echo "Packed: $dist/saya-client_${version}_amd64.deb"
else
    echo "dpkg-deb not found; skipped .deb package"
fi
