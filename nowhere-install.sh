#!/bin/sh
# Adam Nowhere v8.9 update bridge
set -eu
SCRIPT_VERSION="9.6"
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
    x86_64|amd64) asset=adam-bootstrap-linux-amd64; digest=c864044e799d8af4f9199b4ca3714cb78f110e01c03d965159820e4c4e4b7c3c ;;
    aarch64|arm64) asset=adam-bootstrap-linux-arm64; digest=785113eb9768ba995756ee9ec0b3fab7b7d7ba7ed7d1574baf5d147d709dbb61 ;;
    i386|i486|i586|i686) asset=adam-bootstrap-linux-386; digest=5c6dd673bb7a193df71b5b8e330edad1441001b59c19823dd09eab2770c89716 ;;
    armv7l|armv7|armv8l) asset=adam-bootstrap-linux-arm; digest=e381ad4eeb92fd3efa91b790f4687db3171250fa10b03bdaf2fa189525b284ac ;;
    *) echo 'Unsupported architecture.' >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-filesize 33554432 --max-time 120 \
    -o "$work/$asset" "https://github.com/siyep/nowhere-/releases/download/nowhereV9.6/$asset"
(cd "$work" && printf '%s  %s\n' "$digest" "$asset" | sha256sum -c -)
chmod 755 "$work/$asset"
"$work/$asset" --tag nowhereV9.6 --install-dir /usr/local/bin -- "$@"
