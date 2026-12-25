#!/bin/sh
# Runs in the builder, from /src, for the end-to-end run, and simulates
# everything around the kiosk: GitHub (visitor.git, read-only over SSH to
# one key and public over HTTP; and changing.git, public over HTTP, which
# alone gets releases during the run), Go's module proxy (see proxies), the
# PKI (a disposable CA), Entra ID, a mail server and a syslog collector
# (stand-ins that store what they receive), and the people (the driver).
#
#   e2e-builder.sh prepare ADDRESS PREVIOUS
#                                      everything above, with the tree in the
#                                      folder PREVIOUS, the previous release,
#                                      as v0.0.1 on main, /src as v0.1.0, and
#                                      in changing.git a tag v0.3.0 on no
#                                      commit of main
#   e2e-builder.sh broken TAG          a release on main that cannot start
#   e2e-builder.sh fixed TAG           a revert to the commit before it, on main
#   e2e-builder.sh newer KIND          lists a made-up newer release of one
#                                      module of the service (good, unhealthy,
#                                      broken or unknown), of one of the web
#                                      server's (server) or of Caddy (caddy),
#                                      see proxies, and prints its version
#   e2e-builder.sh rebuilt PROGRAM TAG prints the SHA-256 of the program
#                                      (visitor or caddy) built here as a
#                                      kiosk's update run built it, by the
#                                      files of that build in the lab's folder
#                                      kiosk; the service of the release TAG
#   e2e-builder.sh stop                ends every stand-in and any running scene
set -eu
# shellcheck source=scripts/lab/builder-seed.sh
. "$(dirname "$0")/builder-seed.sh"
lab=/srv/e2e
caddy=github.com/caddyserver/caddy/v2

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

# proxies ADDRESS PREVIOUS: the lab's module proxies, as folders of files
# that the driver serves at ADDRESS, and the seed file that names the first.
#
# proxy holds the files that a kiosk's update run asks a proxy for, as the
# real proxy has them now, and lists that name nothing newer: a module's
# newest release is the same for the whole run. The release in PREVIOUS
# asks for its own modules, which a module update since then left behind.
# The modules of Caddy's newest release are here as that one names them, so
# a kiosk finds a set that compiles at once, unless Caddy does not compile
# with the newest release of a module that the service has too. The bare
# story's kiosk has the real proxy, and with it the newest modules of the day.
# The others ask that one only for a file that proxy lacks.
#
# newer holds four releases of rsc.io/qr that nobody published, for the
# one kiosk that asks it before the other (the rebuilds story). Each is the
# newest real release under a higher number, and the newest of all from
# the moment `newer` lists it: good as it is; unhealthy, which ends every
# program built from it; broken, which does not compile; and unknown. The
# first three are in $lab/state/go.sum for the lab's releases, as a real
# release is in Go's checksum database. Nothing vouches for the fourth. A
# release of a module that only Caddy has is made in the same way, and
# $lab/state/server.sum vouches for it.
#
# good is for the updates story's kiosk: the same releases of rsc.io/qr with
# the good one listed from the start. server is for the kiosk of the web
# server's story: a release of Caddy, for which $lab/state/caddy.sum vouches.
proxies() {
  # Go's module cache keeps each answer as the proxy gave it, and two
  # commands can fill it at a time.
  export GOFLAGS=-mod=mod GOMODCACHE="$lab/mod"
  (
    # The two questions about the service: the release's own modules, then
    # the newest.
    for tree in "$2" /src; do
      cp -a "$tree" "$lab/newest"
      cd "$lab/newest"
      go list -deps ./cmd/visitor
      go get -u ./cmd/visitor
      cd "$lab"
      rm -rf "$lab/newest"
    done
  ) >"$lab/service.log" 2>&1 &
  service=$!
  (
    mkdir "$lab/caddy"
    cd "$lab/caddy"
    go mod init caddy
    # As a kiosk chooses it: the newest one that the installed Go can build.
    for version in $(go list -m -versions $caddy | tr ' ' '\n' | grep '^v2\.[0-9]*\.[0-9]*$' | sort -rV); do
      [ -z "$(GOTOOLCHAIN=local go list -m -f '{{.GoVersion}}' "$caddy@$version")" ] || break
    done
    go get "$caddy@$version"
    cat "$(go list -m -f '{{.Dir}}' $caddy)/cmd/caddy/main.go" >main.go
    go list -deps .
    go list -m -f '{{.Version}}' $caddy >"$lab/state/caddy"
  ) >"$lab/caddy.log" 2>&1 &
  wait $! || {
    cat "$lab/caddy.log"
    return 1
  }
  wait "$service" || {
    cat "$lab/service.log"
    return 1
  }
  mv "$lab/mod/cache/download" "$lab/proxy"
  rm -rf "$lab/mod" "$lab/caddy"
  # A list names only releases whose source is here, never a version made
  # from a commit's time and hash: of a module without a release, that one is
  # the newest.
  find "$lab/proxy" -name '@v' -type d | while read -r folder; do
    find "$folder" -name '*.zip' | sed 's/\.zip$//' | sort -V >"$lab/found"
    sed 's|.*/||' "$lab/found" | grep -v '[.-][0-9]\{14\}-[0-9a-f]\{12\}$' >"$folder/list" ||
      [ ! -s "$lab/found" ] || cp "$(tail -n 1 "$lab/found").info" "${folder%/@v}/@latest"
  done
  echo "http://$1:8080/proxy,https://proxy.golang.org" >"$lab/seed/goproxy"

  imitate newer rsc.io/qr
  {
    made_up good 1001
    made_up unhealthy 1002 lab.go 'package qr

import "os"

func init() { os.Exit(3) }'
    made_up broken 1003 lab.go 'package qr

func init() { missing() }'
  } >"$lab/state/go.sum"
  made_up unknown 1004 >/dev/null
  cp -a "$lab/newer" "$lab/good"
  sed 's/ .*//' "$lab/state/newer-good" >>"$lab/good/rsc.io/qr/@v/list"

  imitate newer github.com/caddyserver/zerossl
  made_up server 1001 >"$lab/state/server.sum"
  imitate server $caddy
  made_up caddy 1001 >"$lab/state/caddy.sum"
}

# imitate PROXY MODULE: has made_up write releases of MODULE to the folder
# PROXY, after the newest one that the folder proxy has.
imitate() {
  from=$lab/proxy/$2/@v
  to=$lab/$1/$2/@v
  base=$(tail -n 1 "$from/list")
  mkdir -p "$to"
  cp "$from/list" "$to/list"
}

# made_up KIND NUMBER [FILE CONTENT]: writes the release of that kind, with
# NUMBER in place of the real release's last, and prints its go.sum lines.
made_up() {
  version=${base%.*}.$2
  echo "$version $to/list" >"$lab/state/newer-$1"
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
  # What the kiosk presents to the syslog collector.
  certificate sender 3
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
  # previous.git ends at the first, so a kiosk provisioned from it, which
  # installs its repository's newest release, starts one release behind.
  mkdir "$lab/previous.git" "$lab/changing.git"
  cp -a "$3/." "$lab/work/"
  chown -R git:git "$lab/work" "$lab/previous.git" "$lab/changing.git"
  as_git "git add --all && git commit --quiet --message 'The previous release' &&
    git tag --annotate --message v0.0.1 v0.0.1 &&
    git clone --quiet --bare . $lab/previous.git"
  find "$lab/work" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
  cp -a /src/. "$lab/work/"
  cat "$lab/state/go.sum" >>"$lab/work/go.sum"
  chown -R git:git "$lab/work"
  # A tree identical to the previous release still gets its own commit and
  # tag. The dumb HTTP protocol needs update-server-info after each push,
  # which is what git's sample of this hook runs.
  as_git "git add --all && git commit --quiet --allow-empty --message 'The working tree' &&
    git tag --annotate --message v0.1.0 v0.1.0 &&
    mv $lab/visitor.git/hooks/post-update.sample $lab/visitor.git/hooks/post-update &&
    git push --quiet origin main v0.1.0 &&
    cp -a $lab/visitor.git/. $lab/changing.git/ && git remote set-url origin $lab/changing.git &&
    git checkout --quiet -b side && echo side >>README.md &&
    git commit --quiet --all --message 'A commit that main never gets' &&
    git tag --annotate --message v0.3.0 v0.3.0 && git push --quiet origin v0.3.0 &&
    git checkout --quiet main && git branch --quiet -D side"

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
newer)
  read -r version list <"$lab/state/newer-$2"
  echo "$version" >>"$list"
  echo "$version"
  ;;
rebuilt)
  # A build's file `inputs` names all that decides it: the version of Go
  # (downloaded from the real proxy when the builder has another) in its
  # first line, and the command line in its second. The rest is the source,
  # which is the tag's tree or Caddy's main.go, and go.mod and go.sum. At the
  # lowest priority, beside the scenes the driver plays.
  rm -rf "$lab/rebuilt"
  mkdir -p "$lab/rebuilt/src" "$lab/rebuilt/out"
  [ "$2" = caddy ] || as_git "git archive $3" | tar -x -C "$lab/rebuilt/src"
  cp "$lab/kiosk/"* "$lab/rebuilt/src/"
  (cd "$lab/rebuilt/src" && nice -n 19 env GOFLAGS=-mod=mod GOTOOLCHAIN="$(sed -n '1s/^go-\([0-9.]*\)-r.*/go\1/p' inputs)" \
    sh -c "$(sed -n 2p inputs)")
  sha256sum <"$lab/rebuilt/out/$2" | cut -c1-64
  ;;
stop)
  stop
  ;;
*)
  echo "e2e-builder: unknown command $1" >&2
  exit 1
  ;;
esac
