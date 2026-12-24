#!/bin/sh
# Runs in the builder, from /src, for the end-to-end run, and simulates
# everything around the kiosk: GitHub (a bare repository, read-only over
# SSH to one key, public over HTTP), Go's module proxy (two, see proxies),
# the PKI (a disposable CA), Entra ID, a mail server and a syslog collector
# (stand-ins that store what they receive), and the people (the driver).
#
#   e2e-builder.sh prepare ADDRESS PREVIOUS
#                                      everything above, with the tree in the
#                                      folder PREVIOUS, the previous release,
#                                      as v0.0.1 on main, and /src as v0.1.0
#   e2e-builder.sh broken TAG          a release on main that cannot start
#   e2e-builder.sh fixed TAG           a revert to the commit before it, on main
#   e2e-builder.sh side TAG            a release tag that is on no commit of main
#   e2e-builder.sh newer KIND          lists a made-up newer release of one
#                                      module (good, unhealthy, broken or
#                                      unknown, see proxies) and prints its
#                                      version
#   e2e-builder.sh rebuilt TAG COMMIT GO [LEVEL]
#                                      prints the SHA-256 of the release TAG
#                                      built here as a kiosk's update run
#                                      builds it, from the go.mod and go.sum
#                                      in the lab's folder kiosk
#   e2e-builder.sh scan SHA256         scans what Alpine installed on a kiosk:
#                                      its Caddy, the file caddy in the lab's
#                                      folder with that SHA-256, and the
#                                      packages in the file kiosk.txt there;
#                                      prints the advisories
#   e2e-builder.sh stop                ends every stand-in and any running scene
set -eu
# shellcheck source=scripts/lab/builder-seed.sh
. "$(dirname "$0")/builder-seed.sh"
lab=/srv/e2e

as_git() {
  su git -s /bin/sh -c "cd $lab/work && $1"
}

# certificate NAME DAYS [AGE]: a key and a lab-CA certificate for
# NAME.lab.test, expiring in DAYS days, issued AGE days ago (default 0).
certificate() {
  openssl req -quiet -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$1.lab.test" -addext "subjectAltName=DNS:$1.lab.test" \
    -keyout "$lab/pki/$1.key" -out "$lab/pki/$1.csr" 2>/dev/null
  openssl x509 -req -in "$lab/pki/$1.csr" -CA "$lab/pki/ca.pem" -CAkey "$lab/pki/ca.key" \
    -CAcreateserial -copy_extensions copy -not_before "$(stamp "-${3:-0}")" -not_after "$(stamp "$2")" \
    -out "$lab/pki/$1.pem" 2>/dev/null
}

# stamp DAYS: the time DAYS days from now, as OpenSSL takes it.
stamp() {
  date -u -d "@$(($(date +%s) + $1 * 86400))" +%Y%m%d%H%M%SZ
}

# proxies ADDRESS PREVIOUS: the lab's two module proxies, as folders of
# files that the driver serves at ADDRESS, and the seed file that names the
# first.
#
# proxy holds every file that a kiosk's update run asks a proxy for, as the
# real proxy has them now, and lists that name nothing newer: a module's
# newest release is the same for the whole run. The release in PREVIOUS
# asks for its own modules, which a module update since then left behind.
#
# newer holds four releases of rsc.io/qr that nobody published, for the
# one kiosk that asks it before the other (the updates story). Each is the
# newest real release under a higher number, and the newest of all from
# the moment `newer` lists it: good as it is; unhealthy, which ends every
# program built from it; broken, which does not compile; and unknown. The
# first three are in $lab/state/go.sum for the lab's releases, as a real
# release is in Go's checksum database. Nothing vouches for the fourth.
proxies() {
  # The two questions of the update run: the release's own modules, then
  # the newest. Go's module cache keeps each answer as the proxy gave it.
  for tree in "$2" /src; do
    mkdir "$lab/newest"
    tar -C "$tree" --exclude=./vendor -cf - . | tar -xf - -C "$lab/newest"
    (cd "$lab/newest" && export GOFLAGS=-mod=mod GOMODCACHE="$lab/mod" &&
      go list -deps ./cmd/visitor && go get -u ./cmd/visitor) >"$lab/proxies.log" 2>&1 || {
      cat "$lab/proxies.log"
      return 1
    }
    rm -rf "$lab/newest"
  done
  mv "$lab/mod/cache/download" "$lab/proxy"
  rm -rf "$lab/mod"
  # A list names releases only, never a version made from a commit's time
  # and hash.
  find "$lab/proxy" -name '@v' -type d | while read -r folder; do
    find "$folder" -name '*.info' | sed -e 's|.*/||' -e 's/\.info$//' |
      grep -v '[.-][0-9]\{14\}-[0-9a-f]\{12\}$' >"$folder/list" || true
  done
  echo "http://$1:8080/proxy" >"$lab/seed/goproxy"

  from=$lab/proxy/rsc.io/qr/@v
  to=$lab/newer/rsc.io/qr/@v
  base=$(sort -V "$from/list" | tail -n 1)
  mkdir -p "$to"
  cp "$from/list" "$to/list"
  {
    made_up good 1001
    made_up unhealthy 1002 lab.go 'package qr

import "os"

func init() { os.Exit(3) }'
    made_up broken 1003 lab.go 'package qr

func init() { missing() }'
  } >"$lab/state/go.sum"
  made_up unknown 1004 >/dev/null
}

# made_up KIND NUMBER [FILE CONTENT]: writes the release of that kind, with
# NUMBER in place of the real release's last, and prints its go.sum lines.
made_up() {
  version=${base%.*}.$2
  echo "$version" >"$lab/state/newer-$1"
  shift 2
  "$lab/driver" module "$from" "$base" "$to" "$version" "$@"
}

stop() {
  # A running scene would keep calling a vanished kiosk until its timeout.
  pkill -f "$lab/driver play" || true
  for part in idp directory mail syslog repository; do
    if [ -f "$lab/$part.pid" ]; then
      kill "$(cat "$lab/$part.pid")" 2>/dev/null || true
      rm -f "$lab/$part.pid"
    fi
  done
}

case $1 in
prepare)
  stop
  rm -rf "$lab"
  mkdir -p "$lab/pki" "$lab/seed" "$lab/state"
  # The driver is built once and plays every part.
  go build -o "$lab/driver" ./scripts/lab/driver
  proxies "$2" "$3"

  openssl req -quiet -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 \
    -subj '/CN=visitor-kiosk lab authority' -addext 'basicConstraints=critical,CA:TRUE' \
    -keyout "$lab/pki/ca.key" -out "$lab/pki/ca.pem" 2>/dev/null
  certificate idp 3
  certificate ad 3
  certificate visitor 90
  # visitor-short is within the last fifth of its lifetime, so flagged.
  cp "$lab/pki/visitor.pem" "$lab/pki/visitor-long.pem"
  cp "$lab/pki/visitor.key" "$lab/pki/visitor-long.key"
  certificate visitor 10 60
  mv "$lab/pki/visitor.pem" "$lab/pki/visitor-short.pem"
  mv "$lab/pki/visitor.key" "$lab/pki/visitor-short.key"

  # The same two as other tools give them: a PFX with a password, and a PEM
  # with OpenSSL's bag attributes around each part.
  printf '%s' "$(openssl rand -hex 12)" >"$lab/state/pfx-password"
  openssl pkcs12 -export -inkey "$lab/pki/visitor-short.key" -in "$lab/pki/visitor-short.pem" \
    -certfile "$lab/pki/ca.pem" -passout "file:$lab/state/pfx-password" -out "$lab/state/short.pfx"
  openssl pkcs12 -export -inkey "$lab/pki/visitor-long.key" -in "$lab/pki/visitor-long.pem" \
    -certfile "$lab/pki/ca.pem" -passout pass:x -out "$lab/state/long.pfx"
  openssl pkcs12 -in "$lab/state/long.pfx" -passin pass:x -nodes -out "$lab/state/long.pem" 2>/dev/null
  grep -q 'Bag Attributes' "$lab/state/long.pem"

  repository_for "$lab" git "$2"
  settings_for "$lab" visitor.lab.test
  # Two commits: the previous release as v0.0.1, the working tree as v0.1.0.
  # previous.git ends at the first, so the updates story's kiosk, which
  # installs its repository's newest release, starts one release behind.
  mkdir "$lab/previous.git"
  cp -a "$3/." "$lab/work/"
  chown -R git:git "$lab/work" "$lab/previous.git"
  as_git "git add --all && git commit --quiet --message 'The previous release' &&
    git tag --annotate --message v0.0.1 v0.0.1 &&
    git clone --quiet --bare . $lab/previous.git"
  find "$lab/work" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
  cp -a /src/. "$lab/work/"
  cat "$lab/state/go.sum" >>"$lab/work/go.sum"
  chown -R git:git "$lab/work"
  # The dumb HTTP protocol needs update-server-info after each push. A tree
  # identical to the previous release still gets its own commit and tag.
  as_git "printf '#!/bin/sh\nexec git update-server-info\n' >$lab/visitor.git/hooks/post-update &&
    chmod +x $lab/visitor.git/hooks/post-update &&
    git add --all && git commit --quiet --allow-empty --message 'The working tree' &&
    git tag --annotate --message v0.1.0 v0.1.0 &&
    git push --quiet origin main v0.1.0"

  # The password the first account chooses in place of the default.
  printf '%s' "$(openssl rand -hex 12)" >"$lab/state/admin-password"
  # The directory's people share one; the kiosk's reader account has its own.
  printf '%s' "$(openssl rand -hex 12)" >"$lab/state/directory-password"
  printf '%s' "$(openssl rand -hex 12)" >"$lab/state/reader-password"

  setsid "$lab/driver" idp >"$lab/idp.log" 2>&1 </dev/null &
  echo $! >"$lab/idp.pid"
  setsid "$lab/driver" directory >"$lab/directory.log" 2>&1 </dev/null &
  echo $! >"$lab/directory.pid"
  setsid "$lab/driver" mail >"$lab/mail.log" 2>&1 </dev/null &
  echo $! >"$lab/mail.pid"
  setsid "$lab/driver" syslog >"$lab/syslog.log" 2>&1 </dev/null &
  echo $! >"$lab/syslog.pid"
  setsid "$lab/driver" repository >"$lab/repository.log" 2>&1 </dev/null &
  echo $! >"$lab/repository.pid"
  ;;
broken)
  as_git "sed -i 's/^func main() {\$/func main() {\\n\\tos.Exit(3)/' cmd/visitor/main.go &&
    git commit --quiet --all --message 'A release that cannot start' &&
    git tag --annotate --message $2 $2 && git push --quiet origin main $2"
  ;;
fixed)
  as_git "git revert --no-edit HEAD >/dev/null &&
    git tag --annotate --message $2 $2 && git push --quiet origin main $2"
  ;;
side)
  as_git "git checkout --quiet -b side v0.1.0 && echo side >>README.md &&
    git commit --quiet --all --message 'A commit that main never gets' &&
    git tag --annotate --message $2 $2 && git push --quiet origin $2 &&
    git checkout --quiet main && git branch --quiet -D side"
  ;;
newer)
  version=$(cat "$lab/state/newer-$2")
  echo "$version" >>"$lab/newer/rsc.io/qr/@v/list"
  echo "$version"
  ;;
rebuilt)
  # The build of deploy/update/visitor-update: the tag's tree, the module
  # versions the kiosk built it from (its release's go.mod and go.sum), its
  # version and commit, the kiosk's Go version (downloaded from the real
  # proxy when the builder has another) and its processor level. With a
  # module cache of its own, so that no made-up release stays in the
  # builder's. At the lowest priority, beside the scenes the driver plays.
  rm -rf "$lab/rebuilt" "$lab/rebuilt.mod"
  mkdir "$lab/rebuilt"
  as_git "git archive $2 -- . ':(exclude)vendor'" | tar -x -C "$lab/rebuilt"
  cp "$lab/kiosk/go.mod" "$lab/kiosk/go.sum" "$lab/rebuilt/"
  (cd "$lab/rebuilt" && nice -n 19 env CGO_ENABLED=0 GOFLAGS=-mod=mod GOMODCACHE="$lab/rebuilt.mod" \
    GOPROXY="file://$lab/newer,file://$lab/proxy,https://proxy.golang.org" GOTOOLCHAIN="$4" ${5:+"GOAMD64=$5"} \
    go build -trimpath -ldflags "-s -w -X main.version=$2 -X main.commit=$3" -o "$lab/rebuilt.visitor" ./cmd/visitor)
  sha256sum <"$lab/rebuilt.visitor" | cut -c1-64
  ;;
scan)
  echo "$2  $lab/caddy" | sha256sum -c - >/dev/null
  # A distribution's binary has no symbol table, where the scanner would
  # look for its functions, so the scan stops at the binary's list of
  # modules. A scan that cannot run leaves an empty report, of which
  # vulnreport says NOT SCANNED.
  timeout 300 go tool govulncheck -mode=binary -scan module -format json "$lab/caddy" >"$lab/govulncheck-caddy.json" ||
    : >"$lab/govulncheck-caddy.json"
  go run ./scripts/lab/vulnreport modules "$lab/govulncheck-caddy.json"
  go run ./scripts/lab/vulnreport packages "$lab/kiosk.txt"
  ;;
stop)
  stop
  ;;
*)
  echo "e2e-builder: unknown command $1" >&2
  exit 1
  ;;
esac
