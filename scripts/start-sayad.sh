#!/usr/bin/env bash
# Starts sayad with elevated privileges (sudo) in the context of the invoking
# desktop user: shared Unix socket, SAYA_ALLOW_UID, the user's data dir and
# session bus (needed for the GNOME system proxy via gsettings).
# Usage: scripts/start-sayad.sh [path/to/sayad]
set -euo pipefail

uid=$(id -u)
home=${HOME:?HOME is not set}
runtime=${XDG_RUNTIME_DIR:-/run/user/$uid}
saya_home=${SAYA_HOME:-$home/.local/share/Saya}
socket_dir=${SAYA_SOCKET_DIR:-/run/saya}
bus=${DBUS_SESSION_BUS_ADDRESS:-unix:path=$runtime/bus}

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$script_dir/.." && pwd)
if [[ $# -ge 1 ]]; then
    sayad=$1
elif [[ -x "$root/target/release/sayad" ]]; then
    sayad=$root/target/release/sayad
elif [[ -x "$script_dir/sayad" ]]; then
    sayad=$script_dir/sayad
elif [[ -x "$root/target/debug/sayad" ]]; then
    sayad=$root/target/debug/sayad
else
    echo "sayad не найден; соберите: cargo build --release -p sayad" >&2
    exit 1
fi
if [[ ! -x "$sayad" ]]; then
    echo "sayad не найден или не исполняемый: $sayad" >&2
    exit 1
fi
sayad=$(readlink -f "$sayad")

echo "sayad запускается через sudo (один запрос пароля)."
echo "Сокет: $socket_dir/saya-daemon.sock (владелец сокета: uid $uid)"
echo "Подключение: SAYA_SOCKET_DIR=$socket_dir saya-tui --remote"
echo "             SAYA_SOCKET_DIR=$socket_dir saya connect --remote ..."

exec sudo env \
    HOME="$home" \
    SAYA_HOME="$saya_home" \
    SAYA_SOCKET_DIR="$socket_dir" \
    SAYA_ALLOW_UID="$uid" \
    XDG_RUNTIME_DIR="$runtime" \
    DBUS_SESSION_BUS_ADDRESS="$bus" \
    "$sayad"
