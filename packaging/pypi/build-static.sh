#!/bin/sh
# In an Alpine container, as root: build tincd and tinc, static (musl), from the source in /src into <folder>/linux-x86_64.
#   docker run --rm -v "$PWD:/src:ro" -v "$PWD/packaging/pypi/src/mesh_tinc/dist:/out" alpine:3.24 sh /src/packaging/pypi/build-static.sh /out <commit>
# Without readline: that library is GPL 3 or later, and the programs keep tinc's own licence this way.
set -eu
out="$1/linux-x86_64" commit="$2"
apk add --no-cache git build-base meson samurai pkgconf linux-headers openssl-dev openssl-libs-static zlib-dev zlib-static \
  lz4-dev lz4-static ncurses-dev ncurses-static >/dev/null
git config --global --add safe.directory /src
SOURCE_DATE_EPOCH="$(git -C /src show -s --format=%ct "$commit")"
export SOURCE_DATE_EPOCH
options="--buildtype=release --prefix=/usr --sysconfdir=/etc --localstatedir=/var -Drunstatedir=/run
  --default-library=static --prefer-static -Dstatic=enabled -Dcrypto=openssl -Dlzo=disabled -Dlz4=enabled -Dzlib=enabled
  -Dcurses=enabled -Dreadline=disabled -Dminiupnpc=disabled -Dvde=disabled -Ddocs=disabled -Dtests=disabled -Dsystemd=disabled"
# shellcheck disable=SC2086
meson setup /build /src $options
ninja -C /build src/tincd src/tinc
mkdir -p "$out"
install -m 0755 -s /build/src/tincd /build/src/tinc "$out/"
for b in tincd tinc; do
  if readelf -lW "$out/$b" | grep -q INTERP || readelf -dW "$out/$b" | grep -q '(NEEDED)'; then
    echo "error: $b is not static" >&2
    exit 1
  fi
done
echo "$commit" >"$out/SOURCE_COMMIT"
(cd "$out" && sha256sum tincd tinc >SHA256SUMS)
{
  echo "sha=$commit"
  echo "date=$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%S+0000)"
  echo "arch=x86_64"
  echo "alpine=$(cat /etc/alpine-release)"
  echo "compiler=$(gcc --version | head -1)"
  echo "static_libs=$(apk info -v 2>/dev/null | grep -E '^(openssl-libs-static|zlib-static|lz4-static|ncurses-static|musl)-[0-9]' | sort | tr '\n' ' ' | sed 's/ $//')"
} >"$out/BUILDINFO"
"$out/tincd" --version | head -2
