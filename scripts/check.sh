#!/bin/sh
# The single quality gate. Any failure exits non-zero. It runs where Go is
# installed, which is the lab's builder container: start it with
# scripts/lab/check.
set -eu
cd "$(dirname "$0")/.."

step() {
  printf '\n== %s\n' "$*"
}

step gofmt
unformatted=$(gofmt -l cmd internal migrations scripts web 2>/dev/null || true)
if [ -n "$unformatted" ]; then
  printf 'not formatted:\n%s\n' "$unformatted"
  exit 1
fi

step 'go vet'
go vet -tags browser,budget ./...

step staticcheck
go tool staticcheck -tags browser,budget ./...

step shellcheck
find scripts deploy -type f 2>/dev/null | while read -r file; do
  case $(head -c 9 "$file") in
  '#!/bin/sh') printf '%s\n' "$file" ;;
  esac
done | xargs shellcheck --shell=sh --external-sources
# An OpenRC service script is sh that OpenRC reads. The variables it sets are
# used by OpenRC, and SC2034 would report nothing else about them.
find deploy -type f 2>/dev/null | while read -r file; do
  case $(head -c 18 "$file") in
  '#!/sbin/openrc-run') printf '%s\n' "$file" ;;
  esac
done | xargs -r shellcheck --shell=sh --exclude=SC2034

step 'no em or en dashes'
# The exit status of xargs means nothing here: it is 123 as soon as one of
# several grep runs found no dash, whatever the others found.
dashed=$(find . -type f -not -path './vendor/*' -not -path './.git/*' -print0 |
  xargs -0 -r grep -l -e "$(printf '\342\200\224')" -e "$(printf '\342\200\223')" || true)
if [ -n "$dashed" ]; then
  printf '%s\n' "$dashed"
  echo 'the files above hold an em dash or an en dash'
  exit 1
fi

# The browser tag adds the test that acts as a guest on the kiosk page in a
# headless Chromium, which is installed in the builder.
step 'tests, with the race detector and the browser'
CGO_ENABLED=1 go test -race -count=1 -tags browser ./...

# The handler time budget is absolute, with no stored baseline. It is
# measured without the race detector, which is several times slower, and
# with the database on disk, because /tmp may be in memory.
step 'the handler time budget'
if ! measured=$(TMPDIR=/var/tmp go test -count=1 -tags budget -run TestHandlerTimeBudget -v ./internal/kiosk ./internal/admin); then
  printf '%s\n' "$measured"
  exit 1
fi
printf '%s\n' "$measured" | grep percentile

step govulncheck
go tool govulncheck ./...

step 'release build'
out=$(mktemp -d)
CGO_ENABLED=0 go build -trimpath -mod=vendor \
  -ldflags "-s -w -X main.version=check -X main.commit=check" \
  -o "$out/visitor" ./cmd/visitor
size=$(wc -c <"$out/visitor")
rm -rf "$out"
limit=$((30 * 1024 * 1024))
if [ "$size" -gt "$limit" ]; then
  echo "the release binary is $size bytes, over the budget of $limit"
  exit 1
fi
echo "release binary: $size bytes"

printf '\nall checks passed\n'
