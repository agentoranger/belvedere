#!/bin/sh
# Runs in the builder, from /src, before every lab command: ends what an
# interrupted one left running, makes room, and once a day installs what
# scripts/check.sh needs, Debian's updates and the newest patch release of
# go.mod's Go version. A pass counts for a day (lab_passed) because it was
# made with that day's tools.
set -eu

# The command has the builder to itself (lab_turn), so anything here is an
# earlier run's. An interrupted command's programs run on after its session,
# and would write into the folders emptied below and into this one's records.
# They are known by their working folder: lab_push has just made /src anew.
# Again until none is found, because one can start another meanwhile.
left=1
while [ -n "$left" ]; do
  left=
  for process in /proc/[0-9]*; do
    case $(readlink "$process/cwd" 2>/dev/null) in
    *' (deleted)' | /tmp/* | /var/tmp/*) ! kill -9 "${process#/proc/}" 2>/dev/null || left=1 ;;
    esac
  done
done
# A stopped test program leaves its folders behind.
find /tmp /var/tmp -mindepth 1 -maxdepth 1 ! -name 'systemd-private-*' -exec rm -rf {} +
# Go evicts what it compiled only after five days unused, too late for this
# disk on a busy day, and a module it downloaded never, so caches that crowd
# out a run are emptied.
free() {
  df -Pm /root | awk 'NR == 2 { print $4 }'
}
room=2048
if [ "$(free)" -lt "$room" ] && command -v go >/dev/null 2>&1; then
  echo "builder: $(free) MB are free, so Go's caches are emptied" >&2
  go clean -cache -modcache
fi
if [ "$(free)" -lt "$room" ]; then
  echo "builder: $(free) MB are free and a run needs $room: the builder's disk holds something that is not the harness's" >&2
  exit 1
fi

want=$(sed -n 's/^go \([0-9]*\.[0-9]*\).*/\1/p' go.mod)
[ -n "$want" ] || {
  echo "builder: go.mod does not name a Go version" >&2
  exit 1
}
# Written last, with the Go line and the version of this script it is for, so
# that an installation that stopped halfway, or lacks a package named below
# since, is made again.
installed=/var/cache/lab-installed
wanted="$want $(cksum <"$0")"
if [ -n "$(find "$installed" -mmin -1440 2>/dev/null)" ] && [ "$(cat "$installed")" = "$wanted" ]; then
  exit 0
fi

echo "builder: installing the day's packages and Go release" >&2
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get upgrade -y -qq -o Dpkg::Options::=--force-confold >/dev/null
# gcc and libc6-dev: the race detector needs cgo. The two browsers run the
# page tests; the backup tests compare key fingerprints with the real
# ssh-keygen; the lab's Alpine template is an xz archive.
apt-get install -y -qq --no-install-recommends \
  ca-certificates curl gcc libc6-dev git shellcheck chromium-headless-shell \
  firefox-esr openssh-client xz-utils >/dev/null
apt-get clean

version=$(curl -fsSL 'https://go.dev/dl/?mode=json&include=all' |
  grep -o '"version": *"go[0-9.]*"' | grep -o 'go[0-9.]*' |
  grep -E "^go$want(\.[0-9]+)?\$" | head -n 1)
[ -n "$version" ] || {
  echo "builder: go.dev lists no release of Go $want" >&2
  exit 1
}
if [ "$(head -n 1 /usr/local/go/VERSION 2>/dev/null || true)" != "$version" ]; then
  echo "builder: installing $version" >&2
  file=$version.linux-amd64.tar.gz
  curl -fsSL -o "/tmp/$file" "https://dl.google.com/go/$file"
  sum=$(curl -fsSL "https://dl.google.com/go/$file.sha256")
  echo "$sum  /tmp/$file" | sha256sum -c - >/dev/null
  rm -rf /usr/local/go
  tar -C /usr/local -xzf "/tmp/$file"
  rm "/tmp/$file"
  ln -sf /usr/local/go/bin/go /usr/local/bin/go
  ln -sf /usr/local/go/bin/gofmt /usr/local/bin/gofmt
fi
# Every command builds as a release is built, so what one compiles, the next
# finds in the cache. Only the race detector's tests need cgo, and
# scripts/check.sh turns it on for them.
go env -w CGO_ENABLED=0 GOFLAGS=-trimpath
echo "$wanted" >"$installed"
