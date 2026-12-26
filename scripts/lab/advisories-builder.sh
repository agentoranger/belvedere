#!/bin/sh
# Runs in the builder, from /src, for scripts/lab/advisories: scans the
# service and Caddy, and leaves the reports and what vulnreport makes of
# them in FOLDER. It fails when a file for publication does not match the
# schema of its format.
#
#   advisories-builder.sh FOLDER VERSION
#
# FOLDER holds kiosk.txt, the list of what a kiosk of an end-to-end run has
# installed. The scans run side by side.
set -eu
folder=$1
version=$2
tool=$(go tool -n govulncheck)
listed=$folder/kiosk.txt

# scan REPORT ARGUMENT...: a scan that cannot run, or does not end, leaves an
# empty report, never one cut short: vulnreport then says NOT SCANNED.
scan() {
  report=$folder/$1.json
  shift
  timeout 300 "$tool" -format json "$@" >"$report" || : >"$report"
}

# The service is scanned as the kiosk's Go builds it, which is Alpine's
# newest and can be behind the builder's, and without the lab's own programs,
# which no kiosk has. The build is scanned with its symbol table: for a
# stripped binary the scanner reports every function with a flaw in its
# modules as present.
kiosk_go=$(sed -n 's/^go version \(go[0-9.]*\) .*/\1/p' "$listed")
service() {
  export GOTOOLCHAIN="${kiosk_go:-local}"
  scan source ./cmd/visitor &
  if CGO_ENABLED=0 go build -trimpath -o "$folder/visitor" ./cmd/visitor; then
    scan binary -mode=binary "$folder/visitor"
    (cd "$folder" && go version -m visitor) >"$folder/build.txt"
  fi
  wait
  rm -f "$folder/visitor"
}

# A kiosk's Caddy has no symbol table, so its functions cannot be read from
# the file. It does list what it was built from: its modules, the version of
# Go and the build settings. Its source, put together again from that, is
# scanned and built, and vulnreport compares both with what the kiosk has.
caddy() {
  module=github.com/caddyserver/caddy/v2
  mkdir "$folder/caddy"
  cd "$folder/caddy"
  built_with=$(sed -n 's/^go	\(go[0-9.]*\)$/\1/p' "$listed")
  {
    printf 'module caddy\n\ngo %s\n\nrequire (\n' "${built_with#go}"
    awk '$1 == "dep" && /^dep/ { print "\t" $2 " " $3 }' "$listed"
    echo ')'
  } >go.mod
  setting() {
    sed -n "s/^build	$1=//p" "$listed"
  }
  # A setting that is not listed leaves an empty value, Go's default. Go adds
  # the tag for the cryptographic module by itself.
  CGO_ENABLED=$(setting CGO_ENABLED)
  GOFIPS140=$(setting GOFIPS140)
  GOAMD64=$(setting GOAMD64)
  tags=$(setting -tags | sed 's/,fips140v[0-9.]*$//')
  export CGO_ENABLED GOFIPS140 GOAMD64 GOFLAGS=-mod=mod GOTOOLCHAIN="${built_with:-local}"
  go mod download "$module"
  cat "$(go list -m -f '{{.Dir}}' "$module")/cmd/caddy/main.go" >main.go
  scan caddy -tags "$tags" . &
  # As the update run builds it (deploy/update/visitor-update).
  if go build -tags "$tags" -trimpath -ldflags '-s -w' -o program .; then
    sha256sum <program | cut -d' ' -f1 >"$folder/caddy.sha256"
  fi
  wait
}

# valid SCHEMA KIND: checks a file against its published schema. The validator
# is a tool of this step alone, and no part of the module.
valid() {
  file=belvedere-$version.$2.json
  # OpenVEX has no document without a statement.
  [ -f "$folder/$file" ] || return 0
  (cd "$folder" && GOFLAGS=-mod=mod go run github.com/santhosh-tekuri/jsonschema/cmd/jv@latest \
    --map "$cyclonedx=$folder/schemas" --assert-format "$1" "$file") >"$folder/$2.log" 2>&1 && return
  grep -v '^go: downloading ' "$folder/$2.log" >&2
  return 1
}

date -u +%Y-%m-%dT%H:%M:%SZ >"$folder/scanned.txt"
: >"$folder/build.txt"
: >"$folder/binary.json"
service 2>"$folder/service.log" &
service=$!
(caddy) 2>"$folder/caddy.log" &
caddy=$!
wait "$service" || true
wait "$caddy" || true
rm -rf "$folder/caddy"
# Why a scan left no report, for whoever runs this.
for part in service caddy; do
  grep -v '^go: downloading ' "$folder/$part.log" >&2 || true
done
go run ./scripts/lab/vulnreport "$folder" "$version"

cp security/assessment.schema.json "$folder/schema.json"
# CycloneDX's schema refers to two more. All three come from the repository
# that its website is made from: the website can serve an error page as one.
cyclonedx=http://cyclonedx.org/schema
mkdir "$folder/schemas"
for name in bom-1.6 jsf-0.82 spdx; do
  curl --fail --silent --show-error --max-time 60 --output "$folder/schemas/$name.schema.json" \
    "https://raw.githubusercontent.com/CycloneDX/specification/master/schema/$name.schema.json"
done
valid schema.json security
valid "$cyclonedx/bom-1.6.schema.json" cdx
valid https://raw.githubusercontent.com/openvex/spec/main/openvex_json_schema.json openvex
rm -rf "$folder/schemas"
echo 'every file matches the schema of its format'
