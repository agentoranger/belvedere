#!/bin/sh
# The single quality gate; any failure exits non-zero. It runs in the lab's
# builder container: start it with scripts/lab/check.
set -eu
cd "$(dirname "$0")/.."

# Each heading shows the seconds since the start, to show where time goes.
began=$(date +%s)
step() {
  printf '\n== %s (%ds)\n' "$*" "$(($(date +%s) - began))"
}

# A signal skips the EXIT trap, so signals are turned into an exit.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM

# What a later reader needs to judge this run: the tools, both scan reports
# and the build. scripts/lab/check keeps the folder with the run's receipt;
# without such a caller it goes with the work folder.
records=${RECORDS:-$work/records}
mkdir -p "$records"
started=$(date -u +'%Y-%m-%dT%H:%M:%SZ')

# The scan, shellcheck, the comparison of vendor/ and the search for newer
# modules need nothing from the other steps, so they run beside them; each
# result is read at its own step.
#
# With -format json govulncheck ends with status 0 whatever it found, so
# its status says only that the scan ran; vulnreport reads the findings.
go tool govulncheck -format json ./... >"$records/govulncheck-source.json" 2>"$work/govulncheck" &
govulncheck=$!

# A kiosk on v0.27.1 or an earlier release builds from vendor/ with no
# network, so a file changed there reaches it unseen. Made again from the
# modules that go.sum names, the folder must come out the same.
vendored() {
  go mod verify >/dev/null && go mod vendor -o "$work/vendor" && diff -r vendor "$work/vendor"
}
vendored >"$work/vendored" 2>&1 &
vendored=$!

# Every module is at its newest release ("Baseline" in the design guide).
# The update that brings them there, made on a copy of the tree, must leave
# go.mod as it is. An update that cannot be tried fails too: then nothing
# is known.
newest() {
  mkdir "$work/newest" &&
    tar -cf - --exclude=./vendor --exclude=./.git . | tar -xf - -C "$work/newest" &&
    (cd "$work/newest" && go get -u ./... tool && go mod tidy) &&
    diff go.mod "$work/newest/go.mod"
}
newest >"$work/newest.out" 2>&1 &
newest=$!

# starting_with TEXT FOLDER...: lists the files that begin with TEXT.
starting_with() {
  text=$1
  shift
  find "$@" -type f 2>/dev/null | while read -r file; do
    if [ "$(head -c "${#text}" "$file")" = "$text" ]; then
      printf '%s\n' "$file"
    fi
  done
}
# Spread over several processes, because shellcheck rereads sourced
# scripts for each script; xargs fails when one of them does.
shell_scripts() {
  starting_with '#!/bin/sh' scripts deploy |
    xargs -P "$(nproc)" -n 3 shellcheck --shell=sh --external-sources || return 1
  # OpenRC reads the variables a service script sets, which SC2034 would
  # report as unused.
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

# holding PATTERN-ARGUMENTS: lists the repository's own text files that hold
# a match, so none in vendor/. xargs' status means nothing here: it is 123
# as soon as one grep run found no match.
holding() {
  find . -type f -not -path './vendor/*' -not -path './.git/*' -print0 |
    xargs -0 -r grep -I -l "$@" || true
}

step 'no em or en dashes'
dashed=$(holding -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')")
if [ -n "$dashed" ]; then
  printf '%s\n' "$dashed"
  echo 'the files above hold an em dash or an en dash'
  exit 1
fi

# The repository is public, so a secret committed here is published by the
# next push. The search knows the secrets that have a shape: the first line
# of a private key, and the access tokens of GitHub, Proxmox, AWS, Google,
# Slack and Anthropic. It names the file and never the match, which would
# put the secret into this output and the run's records.
step 'no private key or access token'
secret=$(holding -E \
  -e '^-----BEGIN [A-Z ]*PRIVATE KEY-----' \
  -e 'gh[pousr]_[A-Za-z0-9]{36}' \
  -e 'github_pat_[A-Za-z0-9_]{22}' \
  -e '[A-Za-z0-9._-]+@[a-z]+![A-Za-z0-9._-]+=[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' \
  -e 'AKIA[0-9A-Z]{16}' \
  -e 'AIza[0-9A-Za-z_-]{35}' \
  -e 'xox[baprs]-[0-9A-Za-z-]{10}' \
  -e 'sk-ant-[A-Za-z0-9_-]{20}')
if [ -n "$secret" ]; then
  printf '%s\n' "$secret"
  echo 'the files above hold what has the shape of a private key or an access token'
  exit 1
fi

# The browser tag adds the tests that drive the kiosk and staff pages in the
# builder's headless Chromium. Random order catches a test that depends on
# another; a failed run prints its seed for -shuffle=<seed>. checkptr is off
# for the SQLite library alone (C translated to Go): it makes the tests a
# third slower and tests no code of ours. Coverage counts the service's own
# packages, not the test doubles (names ending in "test") or the lab driver.
step 'tests, with the race detector and the browser, in parallel and in random order'
covered=$(go list ./cmd/... ./internal/... ./web/... ./migrations/... | grep -v 'test$' | paste -sd, -)
if ! CGO_ENABLED=1 go test -race -count=1 -shuffle=on -tags browser \
  -gcflags='modernc.org/...=-d=checkptr=0' \
  -coverpkg="$covered" -coverprofile="$work/cover" ./... >"$work/tests" 2>&1; then
  cat "$work/tests"
  exit 1
fi
sed 's/\tcoverage: .*//' "$work/tests"

# The floor, a little under the actual coverage, catches new code that
# arrived without tests.
step 'coverage'
floor=85
total=$(go tool cover -func="$work/cover" | awk '$1 == "total:" { sub("%", "", $3); print $3 }')
echo "coverage: the tests execute $total% of the statements in the service's packages"
if ! awk -v total="$total" -v floor="$floor" 'BEGIN { exit !(total >= floor) }'; then
  echo "that is below the floor of $floor%"
  go tool cover -func="$work/cover" | awk '$3 == "0.0%" { print "  never run: " $1 " " $2 }'
  exit 1
fi

# All three waited for before the time budgets, so nothing runs beside a
# measurement.
step 'vendor/ against its modules'
if ! wait "$vendored"; then
  cat "$work/vendored"
  echo 'vendor/ is not what go mod vendor makes from the modules in go.sum'
  exit 1
fi

step 'every module at its newest release'
if ! wait "$newest"; then
  cat "$work/newest.out"
  echo 'a module is behind its newest release, or the search for one failed; the update:'
  echo '  sh scripts/lab/go get -u ./... tool && sh scripts/lab/go mod tidy && sh scripts/lab/go mod vendor'
  exit 1
fi

step govulncheck
if ! wait "$govulncheck"; then
  cat "$work/govulncheck"
  exit 1
fi
# Built, not started with go run, which ends with status 1 whatever its
# program ended with.
go build -o "$work/vulnreport" ./scripts/lab/vulnreport
"$work/vulnreport" source "$records/govulncheck-source.json"

# The absolute time budgets (TestStoreTimeBudget, TestHandlerTimeBudget):
# without the race detector, with the database on disk (/tmp may be in
# memory), one package at a time (-p 1) so no measurements overlap.
step 'the time budgets'
if ! measured=$(TMPDIR=/var/tmp go test -count=1 -p 1 -tags budget -run 'TimeBudget$' -v ./internal/store ./internal/kiosk ./internal/admin); then
  printf '%s\n' "$measured"
  exit 1
fi
# A package whose budget test is gone would pass silently, the others'
# lines satisfying the search below.
if unmeasured=$(printf '%s\n' "$measured" | grep -e '\[no tests to run\]' -e '\[no test files\]'); then
  printf '%s\nthe package above has no time budget test\n' "$unmeasured"
  exit 1
fi
printf '%s\n' "$measured" | grep percentile

# build FILE LDFLAGS: the build of the update run, at Go's default processor
# level.
build() {
  CGO_ENABLED=0 go build -trimpath -mod=vendor \
    -ldflags "$2 -X main.version=check -X main.commit=check" -o "$1" ./cmd/visitor
}
step 'release build'
build "$work/visitor" '-s -w'
size=$(wc -c <"$work/visitor")
limit=$((30 * 1024 * 1024))
if [ "$size" -gt "$limit" ]; then
  echo "the release binary is $size bytes, over the budget of $limit"
  exit 1
fi
echo "release binary: $size bytes"

# The scanner finds the functions of a binary in its symbol table, which -s
# removes: it then reports every advisory of the binary's modules as
# present. So it reads the same build with its symbols. What it finds is
# shown and kept, and does not fail the check (status 3): a function in the
# binary is not a function that is called, which the scan of the source
# decides.
step 'govulncheck on the build'
build "$work/visitor-symbols" ''
go tool govulncheck -mode=binary -format json "$work/visitor-symbols" >"$records/govulncheck-binary.json"
"$work/vulnreport" binary "$records/govulncheck-binary.json" || [ $? -eq 3 ]
(cd "$work" && sha256sum visitor visitor-symbols && go version -m visitor) >"$records/build.txt"
{
  echo "started $started"
  sed -n 's/^PRETTY_NAME="\(.*\)"$/\1/p' /etc/os-release
  go version
  go env GOOS GOARCH GOAMD64 | paste -sd' ' -
  go tool staticcheck -version
  shellcheck --version | sed -n 2p
  chromium-headless-shell --version
  gcc --version | sed -n 1p
} >"$records/tools.txt"

printf '\nall checks passed in %d seconds\n' "$(($(date +%s) - began))"
