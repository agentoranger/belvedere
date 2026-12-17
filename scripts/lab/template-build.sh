#!/bin/sh
# Runs inside the builder: builds the lab's Alpine template from the official
# one, which it downloads from Proxmox and verifies against the checksum
# Proxmox publishes for it. The differences are an SSH server, started at
# boot, and the identifier its DHCP client uses to request a lease.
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

# Device nodes cannot be created in an unprivileged container, and a
# container gets its own from the host anyway.
tar -xJf "$work/$official" -C "$work/root" --numeric-owner --exclude='./dev/*'

# The template's own package manager installs the SSH server, so that it
# comes from the template's Alpine release.
cp /etc/resolv.conf "$work/root/etc/resolv.conf"
chroot "$work/root" /sbin/apk add --no-cache openssh-server >/dev/null
chroot "$work/root" /sbin/rc-update add sshd default >/dev/null
rm -f "$work/root/etc/resolv.conf"

# The template's DHCP client identifies itself to the server with an
# identifier it generates at first start from the MAC address and the time,
# and the server assigns the lease to the identifier, not to the MAC
# address. So every new container would hold its own lease until it
# expired, whatever its MAC address. `duid ll` derives the identifier from
# the MAC address alone, so a container re-created under the same VMID
# requests the same lease as the one before it.
sed -i 's/^duid$/duid ll/' "$work/root/etc/dhcpcd.conf"
grep -qx 'duid ll' "$work/root/etc/dhcpcd.conf" || {
  echo "template: $official has no dhcpcd.conf with a duid line" >&2
  exit 1
}

tar -cJf "/tmp/$name" -C "$work/root" --numeric-owner .
rm -rf "$work"
echo "template: built /tmp/$name" >&2
