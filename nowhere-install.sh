#!/bin/sh
# Adam Nowhere v8.9 update bridge
set -eu
SCRIPT_VERSION="9.3"
ACTION=${1:-}
case "$ACTION" in
    --version|-V) printf 'nowhere-install.sh %s\n' "$SCRIPT_VERSION"; exit 0 ;;
esac
if [ -x /usr/local/bin/adam-core ] &&
    /usr/local/bin/adam-core internal-release 2>/dev/null | grep -q '^adam-core-native nowhereV'; then
    exec /usr/local/bin/adam-core "$@"
fi
case "$0:$ACTION" in
    /usr/local/bin/adam-nowhere-manager.sh:maintain|/usr/local/bin/adam-nowhere-manager.sh:watchdog)
        if [ -x "$0.bak" ]; then export ADAM_REEXEC=1; exec "$0.bak" "$@"; fi;;
esac
case "$(uname -m)" in
    x86_64|amd64) asset=adam-bootstrap-linux-amd64; digest=8d7e464f4f073b2ccd3f63aa3abb3ffa88b19cb972bcf6b10e8fd7ed71196820 ;;
    aarch64|arm64) asset=adam-bootstrap-linux-arm64; digest=9b7644e7da8c64c96222d5d56d4cfffa1d28fa9099eceda39092dd351c6ae68a ;;
    i386|i486|i586|i686) asset=adam-bootstrap-linux-386; digest=34e7a6f60e6861230c1d3b63a94c9c6217f1648bd8de4201b95efd819d36bc79 ;;
    armv7l|armv7|armv8l) asset=adam-bootstrap-linux-arm; digest=26eb6fd3daa1350a53037d8cb956aea5b4d74f8e7433bf1ecb0dac001ea922a8 ;;
    *) echo 'Unsupported architecture.' >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-filesize 33554432 --max-time 120 \
    -o "$work/$asset" "https://github.com/siyep/nowhere-/releases/download/nowhereV9.3/$asset"
(cd "$work" && printf '%s  %s\n' "$digest" "$asset" | sha256sum -c -)
chmod 755 "$work/$asset"
"$work/$asset" --tag nowhereV9.3 --install-dir /usr/local/bin -- "$@"
