#!/bin/sh
# Downloads a Dazy release and installs it. Arguments go to `dazy install`.
#   DAZY_VERSION=v0.2.0 sh install.sh      a given release instead of the latest
set -eu

repo=https://github.com/AleMizandari/Dazy
version=${DAZY_VERSION:-latest}

case $(uname -m) in
    x86_64 | aarch64) archive=dazy-linux-$(uname -m).tar.gz ;;
    *) echo "no release for $(uname -m)" >&2; exit 1 ;;
esac
case $version in
    latest) url=$repo/releases/latest/download ;;
    *) url=$repo/releases/download/$version ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
curl -fsSL -O "$url/$archive" -O "$url/$archive.sha256"
sha256sum --check --quiet "$archive.sha256"
tar -xzf "$archive"
./dazy/dazy install "$@"
