#!/bin/bash
# Installs or updates Blindspot.
#   sudo ./install.sh                 asks what this server is
#   sudo ./install.sh panel [flags]   entry server; flags: blindspot init -h
#   sudo ./install.sh node CODE       exit server; the code comes from the panel
#   sudo ./install.sh restore FILE    entry server from a backup; flags: --endpoint HOST
# Add --build to compile from source instead of using dist/.
set -euo pipefail
from=$PWD
cd "$(dirname "$(readlink -f "$0")")"
die() { echo "install: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || die "run with sudo"
command -v apt-get >/dev/null || die "Ubuntu or Debian is required"
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) die "unsupported CPU: $(uname -m)" ;;
esac

role='' build=0 args=()
for a in "$@"; do
  case "$a" in
    --build) build=1 ;;
    panel | node | restore) if [ -z "$role" ]; then role=$a; else args+=("$a"); fi ;;
    *) args+=("$a") ;;
  esac
done

# An installed server is updated without questions.
installed=''
[ ! -e /etc/blindspot/install.json ] || installed=panel
[ ! -e /etc/blindspot/node.json ] || installed=node
if [ -n "$installed" ]; then
  [ "$role" != restore ] || die "Blindspot is already installed here. Remove it first: blindspot uninstall"
  [ "${role:-$installed}" = "$installed" ] || die "this server already is the $installed. Remove it first: blindspot uninstall"
  role=$installed args=()
elif [ -z "$role" ] && [ "${#args[@]}" -gt 0 ]; then
  role=panel # flags belong to the panel
fi
if [ -z "$role" ]; then
  printf '\n  1) Panel   entry server, peers connect here\n  2) Node    exit server, traffic leaves here\n  3) Restore entry server from a backup\n\n'
  while [ -z "$role" ]; do
    read -rp "Install [1/2/3]: " n || die "no answer; use: ./install.sh panel, or: ./install.sh node CODE"
    case "$n" in 1 | panel) role=panel ;; 2 | node) role=node ;; 3 | restore) role=restore ;; esac
  done
fi
if [ "$role" = node ] && [ -z "$installed" ] && [ "${#args[@]}" = 0 ]; then
  echo "Panel: Nodes > Add node"
  while [ "${#args[@]}" = 0 ]; do
    read -rp "Join code: " code || die "no code; use: ./install.sh node CODE"
    case "$code" in BS1-*) args=("$code") ;; esac
  done
fi
if [ "$role" = restore ]; then
  while [ "${#args[@]}" = 0 ]; do
    read -erp "Backup file: " file || die "no file; use: ./install.sh restore FILE"
    if [ -n "$file" ]; then args=("$file"); fi
  done
  case "${args[0]}" in /*) ;; *) args[0]=$from/${args[0]} ;; esac
  [ -f "${args[0]}" ] || die "no such file: ${args[0]}"
fi

echo "Installing packages..."
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
# A fresh VPS often still runs its own updates, so wait for the lock.
apt=(apt-get -qq -o DPkg::Lock::Timeout=300)
"${apt[@]}" update </dev/null || echo "apt update reported errors, going on" >&2
"${apt[@]}" install -y wireguard-tools nftables iproute2 iputils-ping qrencode ca-certificates </dev/null >/dev/null

if [ "$build" = 1 ]; then
  command -v go >/dev/null || die "--build needs Go 1.22 or newer"
  ./build.sh
fi
(cd dist && sha256sum --quiet -c SHA256SUMS) || die "dist/ is damaged, clone the repository again"

if [ "$role" != node ]; then
  install -d -m 0755 /usr/local/lib/blindspot
  install -m 0755 dist/blindspot-linux-amd64 dist/blindspot-linux-arm64 /usr/local/lib/blindspot/
fi
install -m 0755 "dist/blindspot-linux-$arch" /usr/local/bin/blindspot
case "$role" in panel) cmd="init" ;; node) cmd="join" ;; *) cmd="restore" ;; esac
exec /usr/local/bin/blindspot "$cmd" ${args[@]+"${args[@]}"}
