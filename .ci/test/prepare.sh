#!/bin/sh

set -eux

if [ -n "${HOST:-}" ]; then
  # Without this mount update-binfmts registers nothing and foreign binaries fail with "Exec format error"
  mountpoint -q /proc/sys/fs/binfmt_misc || mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc || true
  update-binfmts --enable
  # Debian 13's qemu-user-binfmt ships its formats only as systemd binfmt.d files, and a container has no
  # systemd to load them: register them by hand (the kernel's table is shared, so skip what is there).
  for f in /usr/lib/binfmt.d/qemu-*.conf; do
    [ -e "$f" ] || continue
    name=$(cut -d: -f2 "$f")
    [ -e "/proc/sys/fs/binfmt_misc/$name" ] || grep -v '^#' "$f" >/proc/sys/fs/binfmt_misc/register
  done
  rm -f /dev/net/tun
fi

if [ -n "$CI" ]; then
  # Workaround for ip netns exec messing with /sys mount in containers
  mount -t sysfs --make-private sysfs "$(mktemp -d)"
fi
