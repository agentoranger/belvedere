#!/bin/sh
# Runs in the builder: builds the lab's Alpine template from Proxmox's
# official one, verified against its published checksum, adding an SSH
# server started at boot and changing the DHCP client's lease identifier.
#
#   template-build.sh <official file name> <lab file name>
set -eu
official=$1
name=$2
mirror=https://download.proxmox.com/images
work=/tmp/lab-template

command -v xz >/dev/null 2>&1 || {
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends xz-utils >/dev/null
}

rm -rf "$work"
mkdir -p "$work/root"
curl -fsSL -o "$work/$official" "$mirror/system/$official"

# Proxmox's template index lists each file with its SHA-512.
want=$(curl -fsSL "$mirror/aplinfo-pve-9.dat" |
  awk -v file="system/$official" '
    $1 == "Location:" { found = ($2 == file) }
    $1 == "sha512sum:" && found { print $2; exit }')
[ -n "$want" ] || {
  echo "template: Proxmox's index does not list $official" >&2
  exit 1
}
echo "$want  $work/$official" | sha512sum -c - >/dev/null

# An unprivileged container cannot make device nodes, and gets its own.
tar -xJf "$work/$official" -C "$work/root" --numeric-owner --exclude='./dev/*'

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
  echo "template: $official has no dhcpcd.conf with a duid line" >&2
  exit 1
}

tar -cJf "/tmp/$name" -C "$work/root" --numeric-owner .
rm -rf "$work"
echo "template: built /tmp/$name" >&2
