#!/bin/sh
# Runs inside the builder container, from /src: installs what scripts/check.sh
# needs, and the newest patch release of the Go version that go.mod names.
# Safe to run before every check: it does nothing once everything is
# installed. It also makes room for the run.
set -eu

# A harness command has the builder to itself (lab_turn), so whatever is in
# the temporary folders was left by an earlier run: a test program that is
# stopped at its first failure, or together with its run, does not remove the
# folders of its tests.
find /tmp /var/tmp -mindepth 1 -maxdepth 1 ! -name 'systemd-private-*' -exec rm -rf {} +
# The build cache keeps every version of every package it ever built, and Go
# removes an entry only when it was not used for five days. On the builder's
# disk that is too late after a day of many changes, so a cache that leaves
# less room than a run needs is emptied: the next run builds everything once.
free() {
  df -Pm /root | awk 'NR == 2 { print $4 }'
}
room=2048
if [ "$(free)" -lt "$room" ] && command -v go >/dev/null 2>&1; then
  echo "builder: $(free) MB are free, so the build cache is emptied" >&2
  go clean -cache
fi
if [ "$(free)" -lt "$room" ]; then
  echo "builder: $(free) MB are free and a run needs $room: the builder's disk holds something that is not the harness's" >&2
  exit 1
fi

if ! command -v shellcheck >/dev/null 2>&1 || ! command -v gcc >/dev/null 2>&1 ||
  ! command -v chromium-headless-shell >/dev/null 2>&1 || ! command -v ssh-keygen >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  # gcc and libc6-dev are for the race detector, which needs cgo. The
  # headless browser runs the kiosk page's test, and the backup tests check
  # their key fingerprints against the real ssh-keygen.
  apt-get install -y -qq --no-install-recommends \
    ca-certificates curl gcc libc6-dev git shellcheck chromium-headless-shell \
    openssh-client >/dev/null
fi

want=$(sed -n 's/^go \([0-9]*\.[0-9]*\).*/\1/p' go.mod)
[ -n "$want" ] || {
  echo "builder: go.mod does not name a Go version" >&2
  exit 1
}
have=$(head -n 1 /usr/local/go/VERSION 2>/dev/null || true)
case $have in
"go$want" | "go$want".*) exit 0 ;;
esac

version=$(curl -fsSL 'https://go.dev/dl/?mode=json&include=all' |
  grep -o '"version": *"go[0-9.]*"' | grep -o 'go[0-9.]*' |
  grep -E "^go$want(\.[0-9]+)?\$" | head -n 1)
[ -n "$version" ] || {
  echo "builder: go.dev lists no release of Go $want" >&2
  exit 1
}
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
