#!/usr/bin/env bash
# Builds and installs Saya Client on Linux x86_64.
#
# Usage:
#   scripts/install-linux.sh            user-local install into ~/.local/share/Saya/app
#   scripts/install-linux.sh --systemd  root-owned install into /usr/local plus the
#                                       saya-daemon@<uid> systemd service
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
MODE=user
for arg in "$@"; do
    case "$arg" in
        --systemd) MODE=systemd ;;
        -h|--help)
            sed -n '2,8p' "${BASH_SOURCE[0]}"
            exit 0
            ;;
        *)
            echo "неизвестный аргумент: $arg" >&2
            exit 2
            ;;
    esac
done

cargo build --release --manifest-path "$ROOT/Cargo.toml" -p saya-cli -p saya-tui -p sayad

stage=$ROOT/dist/Saya-linux
rm -rf "$stage"
mkdir -p "$stage"
install -m 0755 "$ROOT/target/release/saya" "$stage/saya"
install -m 0755 "$ROOT/target/release/saya-tui" "$stage/saya-tui"
install -m 0755 "$ROOT/target/release/sayad" "$stage/sayad"
install -m 0644 "$ROOT/README.md" "$ROOT/LICENSE" "$stage/"

if [[ "$MODE" == user ]]; then
    dest="${XDG_DATA_HOME:-$HOME/.local/share}/Saya/app"
    mkdir -p "$dest" "$HOME/.local/bin" "$HOME/.local/share/applications"
    install -m 0755 "$stage/saya" "$stage/saya-tui" "$stage/sayad" "$dest/"
    install -m 0644 "$ROOT/README.md" "$ROOT/LICENSE" "$dest/"
    ln -sf "$dest/saya" "$HOME/.local/bin/saya"
    ln -sf "$dest/saya-tui" "$HOME/.local/bin/saya-tui"
    sed "s|^Exec=.*|Exec=$dest/saya-tui|" "$ROOT/packaging/saya-tui.desktop" \
        > "$HOME/.local/share/applications/saya-tui.desktop"
    echo "Saya Client установлен в $dest"
    echo "CLI/TUI: $HOME/.local/bin/saya и $HOME/.local/bin/saya-tui (добавьте ~/.local/bin в PATH)"
    echo "Привилегированный демон: $ROOT/scripts/start-sayad.sh \"$dest/sayad\""
    echo "Затем: SAYA_SOCKET_DIR=/run/saya saya-tui --remote"
    exit 0
fi

uid=$(id -u)
home=${HOME:?HOME is not set}
runtime=${XDG_RUNTIME_DIR:-/run/user/$uid}
saya_home=${SAYA_HOME:-$home/.local/share/Saya}
bus=${DBUS_SESSION_BUS_ADDRESS:-unix:path=$runtime/bus}

sudo install -d -m 0755 /usr/local/lib/saya
sudo install -m 0755 "$stage/saya" "$stage/saya-tui" "$stage/sayad" /usr/local/lib/saya/
sudo ln -sf /usr/local/lib/saya/saya /usr/local/bin/saya
sudo ln -sf /usr/local/lib/saya/saya-tui /usr/local/bin/saya-tui
sudo ln -sf /usr/local/lib/saya/sayad /usr/local/bin/sayad
sudo install -m 0644 "$ROOT/packaging/systemd/saya-daemon@.service" \
    /etc/systemd/system/saya-daemon@.service
sudo install -m 0644 "$ROOT/packaging/saya-tui.desktop" /usr/share/applications/saya-tui.desktop
sudo install -d -m 0755 /etc/saya-daemon
printf 'SAYA_HOME=%s\nHOME=%s\nXDG_RUNTIME_DIR=%s\nDBUS_SESSION_BUS_ADDRESS=%s\n' \
    "$saya_home" "$home" "$runtime" "$bus" \
    | sudo tee "/etc/saya-daemon/$uid.env" >/dev/null
sudo chmod 0644 "/etc/saya-daemon/$uid.env"
sudo systemctl daemon-reload
sudo systemctl enable --now "saya-daemon@$uid.service"

echo "Saya Client установлен в /usr/local/lib/saya (systemd: saya-daemon@$uid)"
echo "Проверка: systemctl status saya-daemon@$uid"
echo "TUI через демон: SAYA_SOCKET_DIR=/run/saya saya-tui --remote"
echo "CLI через демон: SAYA_SOCKET_DIR=/run/saya saya connect --remote ..."
echo "Удаление: sudo systemctl disable --now saya-daemon@$uid; sudo rm -rf /usr/local/lib/saya /etc/systemd/system/saya-daemon@.service /etc/saya-daemon/$uid.env"
