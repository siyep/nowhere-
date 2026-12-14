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
    x86_64|amd64) asset=adam-bootstrap-linux-amd64; digest=fb7868feb9dec248130cc6c1ad1e913df6969b8a1710a6c9c06cc2f35c0f544a ;;
    aarch64|arm64) asset=adam-bootstrap-linux-arm64; digest=a612e0dcb6d0925d8f63f038d43076bc01419a74277a17528610dec9f3dfb398 ;;
    i386|i486|i586|i686) asset=adam-bootstrap-linux-386; digest=997d3ebe839b720af1eb9fd7c26abc5f2ea92b72144fbfd7fdf793816a3022e9 ;;
    armv7l|armv7|armv8l) asset=adam-bootstrap-linux-arm; digest=a56dbd9b4f7be5f30dd7d6682774e26ffb987c1e64753bb9939d4eaed4736cd1 ;;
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
