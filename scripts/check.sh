#!/bin/sh
# The single quality gate. Any failure exits non-zero. It runs where Go is
# installed, which is the lab's builder container: start it with
# scripts/lab/check.
set -eu
cd "$(dirname "$0")/.."

# Each step's heading shows the seconds since the check began, so that the
# output shows where the time goes.
began=$(date +%s)
step() {
  printf '\n== %s (%ds)\n' "$*" "$(($(date +%s) - began))"
}

# The shell runs the EXIT trap when it exits, but not when a signal kills
# it, so the signals are turned into an exit.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# The vulnerability check uses one core and needs nothing from the other
# steps, so it runs beside them. Its result is read where its step is. The
# same holds for shellcheck.
go tool govulncheck ./... >"$work/govulncheck" 2>&1 &
govulncheck=$!

# starting_with TEXT FOLDER...: lists the files in the folders that begin
# with TEXT.
starting_with() {
  text=$1
  shift
  find "$@" -type f 2>/dev/null | while read -r file; do
    if [ "$(head -c "${#text}" "$file")" = "$text" ]; then
      printf '%s\n' "$file"
    fi
  done
}
# The scripts are shared out among several processes, because shellcheck
# reads the scripts that a script sources again for each script. xargs
# fails when one of them does, and their output names each file.
shell_scripts() {
  starting_with '#!/bin/sh' scripts deploy |
    xargs -P "$(nproc)" -n 3 shellcheck --shell=sh --external-sources || return 1
  # An OpenRC service script is sh that OpenRC reads. OpenRC uses the
  # variables it sets, which SC2034 would report as unused.
  starting_with '#!/sbin/openrc-run' deploy |
    xargs -r shellcheck --shell=sh --exclude=SC2034
}
shell_scripts >"$work/shellcheck" 2>&1 &
shellcheck=$!

step gofmt
unformatted=$(gofmt -l cmd internal migrations scripts web)
if [ -n "$unformatted" ]; then
  printf 'not formatted:\n%s\n' "$unformatted"
  exit 1
fi

step 'go vet'
go vet -tags browser,budget ./...

step staticcheck
go tool staticcheck -tags browser,budget ./...

step shellcheck
if ! wait "$shellcheck"; then
  cat "$work/shellcheck"
  exit 1
fi

step 'no em or en dashes'
# The exit status of xargs means nothing here: it is 123 as soon as one of
# several grep runs found no dash, whatever the others found.
dashed=$(find . -type f -not -path './vendor/*' -not -path './.git/*' -print0 |
  xargs -0 -r grep -I -l -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" || true)
if [ -n "$dashed" ]; then
  printf '%s\n' "$dashed"
  echo 'the files above hold an em dash or an en dash'
  exit 1
fi

# The browser tag adds the tests that act as a guest on the kiosk page and
# as an Administrator on the staff pages, in the builder's headless Chromium.
#
# The tests of a package run in parallel and in a random order, so a test
# that depends on another test, or on running alone, fails here. A failed
# run prints its seed, and -shuffle=<seed> repeats its order.
#
# The race detector also checks every pointer conversion (checkptr). That is
# turned off for the SQLite library alone, which is C translated to Go: the
# check makes the tests a third slower there and tests no code of this
# project.
#
# Coverage counts the statements of the service's own packages. The test
# doubles (the packages whose names end in "test") and the lab's driver are
# not part of the binary.
step 'tests, with the race detector and the browser, in parallel and in random order'
covered=$(go list ./cmd/... ./internal/... ./web/... ./migrations/... | grep -v 'test$' | paste -sd, -)
if ! CGO_ENABLED=1 go test -race -count=1 -shuffle=on -tags browser \
  -gcflags='modernc.org/...=-d=checkptr=0' \
  -coverpkg="$covered" -coverprofile="$work/cover" ./... >"$work/tests" 2>&1; then
  cat "$work/tests"
  exit 1
fi
sed 's/\tcoverage: .*//' "$work/tests"

# The floor is a little under what the tests cover. It does not say that the
# tests are good, only that new code did not arrive without any.
step 'coverage'
floor=85
total=$(go tool cover -func="$work/cover" | awk '$1 == "total:" { sub("%", "", $3); print $3 }')
echo "coverage: the tests execute $total% of the statements in the service's packages"
if ! awk -v total="$total" -v floor="$floor" 'BEGIN { exit !(total >= floor) }'; then
  echo "that is below the floor of $floor%"
  go tool cover -func="$work/cover" | awk '$3 == "0.0%" { print "  never run: " $1 " " $2 }'
  exit 1
fi

# The vulnerability check is waited for before the time budget, so that no
# process this script started runs beside a measurement.
step govulncheck
if ! wait "$govulncheck"; then
  cat "$work/govulncheck"
  exit 1
fi
cat "$work/govulncheck"

# The time budgets are absolute, with no stored baseline: the store's own
# methods (TestStoreTimeBudget) and the server's handlers
# (TestHandlerTimeBudget). They are measured without the race detector,
# which is several times slower, with the database on disk, because /tmp may
# be in memory, and one package at a time (-p 1), so that no package's
# measurement runs beside another's.
step 'the time budgets'
if ! measured=$(TMPDIR=/var/tmp go test -count=1 -p 1 -tags budget -run 'TimeBudget$' -v ./internal/store ./internal/kiosk ./internal/admin); then
  printf '%s\n' "$measured"
  exit 1
fi
# A package whose budget test is gone passes too, and the other packages'
# lines would satisfy the search below. Go says that it ran nothing there.
if unmeasured=$(printf '%s\n' "$measured" | grep -e '\[no tests to run\]' -e '\[no test files\]'); then
  printf '%s\nthe package above has no time budget test\n' "$unmeasured"
  exit 1
fi
printf '%s\n' "$measured" | grep percentile

step 'release build'
CGO_ENABLED=0 go build -trimpath -mod=vendor \
  -ldflags "-s -w -X main.version=check -X main.commit=check" \
  -o "$work/visitor" ./cmd/visitor
size=$(wc -c <"$work/visitor")
limit=$((30 * 1024 * 1024))
if [ "$size" -gt "$limit" ]; then
  echo "the release binary is $size bytes, over the budget of $limit"
  exit 1
fi
echo "release binary: $size bytes"

printf '\nall checks passed in %d seconds\n' "$(($(date +%s) - began))"
