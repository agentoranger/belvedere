#!/bin/sh
# Runs in the builder: prints the lab's Alpine template, made from the
# official one at URL, which must have the SHA-512 given. It adds an SSH
# server started at boot, which the harness needs, and changes how the DHCP
# client asks for its lease.
#
#   template-build.sh URL SHA512
set -eu
work=/var/tmp/lab-template
mkdir -p "$work/root"
curl -fsSL -o "$work/official" "$1"
echo "$2  $work/official" | sha512sum -c - >/dev/null

# An unprivileged container cannot make device nodes, and gets its own.
tar -xJf "$work/official" -C "$work/root" --numeric-owner --exclude='./dev/*'

# Through the template's own apk, to match its Alpine release.
cp /etc/resolv.conf "$work/root/etc/resolv.conf"
chroot "$work/root" /sbin/apk add --no-cache openssh-server >/dev/null
chroot "$work/root" /sbin/rc-update add sshd default >/dev/null
rm -f "$work/root/etc/resolv.conf"

# The default DUID mixes in the time of first start, so every new container
# would take a new lease. `duid ll` uses the MAC address alone, fixed per
# VMID (lab_mac in lib.sh).
sed -i 's/^duid$/duid ll/' "$work/root/etc/dhcpcd.conf"
grep -qx 'duid ll' "$work/root/etc/dhcpcd.conf" || {
  echo 'template: the official one has no dhcpcd.conf with a duid line' >&2
  exit 1
}

tar -cJ -C "$work/root" --numeric-owner .
