#!/bin/sh
# Runs inside the builder container, from /src: installs what scripts/check.sh
# needs, and the newest patch release of the Go version that go.mod names.
# Safe to run before every check: it does nothing once everything is
# installed.
set -eu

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
