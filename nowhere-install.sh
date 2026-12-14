#!/bin/sh
# Adam Nowhere v8.9 update bridge
set -eu
SCRIPT_VERSION="9.4"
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
    x86_64|amd64) asset=adam-bootstrap-linux-amd64; digest=37754262bf224fbdaf85d600ae66fbb6311d10653ae9eb370a2481d9a3706db5 ;;
    aarch64|arm64) asset=adam-bootstrap-linux-arm64; digest=18228ceb57e9fa5de3514f5f1f00868c52d47f6efa78b45bb5a95c21947fd4ee ;;
    i386|i486|i586|i686) asset=adam-bootstrap-linux-386; digest=52f6f78f0d24956e3a8667622326ae5d44115ce3f18ac139a61b6452c9103bae ;;
    armv7l|armv7|armv8l) asset=adam-bootstrap-linux-arm; digest=894e7463592389e47d4426e324f17f9fad5ef7f45aafba615f79b562927d66f7 ;;
    *) echo 'Unsupported architecture.' >&2; exit 1 ;;
esac
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --max-filesize 33554432 --max-time 120 \
    -o "$work/$asset" "https://github.com/siyep/nowhere-/releases/download/nowhereV9.4/$asset"
(cd "$work" && printf '%s  %s\n' "$digest" "$asset" | sha256sum -c -)
chmod 755 "$work/$asset"
"$work/$asset" --tag nowhereV9.4 --install-dir /usr/local/bin -- "$@"
