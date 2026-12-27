#!/bin/sh
# Provisions an empty Alpine container into a running kiosk. Run it as root,
# in the container, from a clone of the repository or from a copy of its
# deploy/ folder:
#
#   sh deploy/provision/provision.sh [seed folder]
#
# The kiosk follows the repository of the clone the first run came from,
# else the project's own; a later run changes that only through
# `repository` in the seed folder. Without a supplied certificate the
# container makes a self-signed one; every other setting is made on the
# staff pages after the first sign-in.
#
# The optional seed folder (default /root/visitor-seed) holds files to put
# in place before anyone signs in:
#
#   cert.pem      the certificate, with its chain
#   key.pem       the certificate's private key
#   visitor.env   the address, the sites and the retention period, one
#                 KEY=value per line (docs/DESIGN.md, "Configuration")
#   repository    the repository's URL, if it is not the clone's, or to
#                 change the repository of a kiosk that is set up
#   deploy_key    an SSH key with read access to the repository, for a
#                 private repository read over SSH
#   known_hosts   the repository host's key, if the host is not GitHub
#   goproxy       the URL of a Go module proxy, for a site that keeps its
#                 own; without it a kiosk asks proxy.golang.org
#
# Idempotent: every step checks the current state first, so a later run
# needs seed files only for what is to change.
set -eu
umask 022
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH

here=$(cd "$(dirname "$0")" && pwd)
seed=${1:-/root/visitor-seed}
releases=/usr/local/lib/visitor
changes=0

die() {
  printf 'provision: %s\n' "$*" >&2
  exit 1
}

changed() {
  changes=$((changes + 1))
  printf 'provision: %s\n' "$*"
}

# put SOURCE TARGET OWNER:GROUP MODE: installs a file unless the target has
# the same content, owner and mode, through a rename so that a run cut
# short never leaves part of a file.
put() {
  if cmp -s "$1" "$2" && [ "$(stat -c '%U:%G %a' "$2")" = "$3 ${4#0}" ]; then
    return 0
  fi
  install -o "${3%:*}" -g "${3#*:}" -m "$4" "$1" "$2.new"
  mv -f "$2.new" "$2"
  changed "installed $2"
}

# write TARGET OWNER:GROUP MODE: puts its standard input.
write() {
  cat >"$scratch"
  put "$scratch" "$@"
}

# seeded NAME TARGET OWNER:GROUP MODE: puts the seed folder's file of that
# name, if there is one.
seeded() {
  [ ! -f "$seed/$1" ] || put "$seed/$1" "$2" "$3" "$4"
}

link() {
  if [ "$(readlink "$2" 2>/dev/null || true)" != "$1" ]; then
    ln -sfn "$1" "$2"
    changed "linked $2"
  fi
}

folder() {
  [ -d "$1" ] || changed "made $1"
  install -d -o "${2%:*}" -g "${2#*:}" -m "$3" "$1"
}

enabled() {
  if [ ! -e "/etc/runlevels/default/$1" ]; then
    rc-update --quiet add "$1" default
    changed "enabled $1"
  fi
}

[ "$(id -u)" = 0 ] || die 'run this as root'
[ -f /etc/alpine-release ] || die 'this is not Alpine'
if [ -d "$seed" ]; then
  chmod -R go-rwx "$seed"
fi

# A signal skips the EXIT trap, so signals are turned into an exit.
scratch=$(mktemp)
made=
trap 'rm -rf "$scratch" "$made"' EXIT
trap 'exit 1' HUP INT TERM

# Alpine's latest-stable, so the update run's upgrade moves to each next
# Alpine release.
write /etc/apk/repositories root:root 0644 <<'EOF'
https://dl-cdn.alpinelinux.org/alpine/latest-stable/main
https://dl-cdn.alpinelinux.org/alpine/latest-stable/community
EOF
apk update --quiet

# Go and git build each release; the SSH and SMB clients carry backups;
# curl, openssl and the trusted certificates serve the update run's checks;
# tzdata gives the site's time zone. Alpine's Caddy serves until the update
# run has built one, which later removes the package.
missing=
for package in go git openssh-client-default openssh-keygen samba-client \
  ca-certificates curl openssl logrotate tzdata caddy; do
  [ "$package" != caddy ] || [ ! -x /usr/local/bin/caddy ] || continue
  apk info --quiet --installed "$package" || missing="$missing $package"
done
if [ -n "$missing" ]; then
  # Upgrade before adding; otherwise the update run below upgrades.
  apk upgrade --available --quiet
  # shellcheck disable=SC2086
  apk add --quiet $missing
  changed "installed the packages:$missing"
fi

# Two users without shell or password: visitor owns only its data,
# visitor-build only its work folder. Caddy joins group visitor to reach
# the socket.
if ! getent group visitor >/dev/null; then
  addgroup -S visitor
  changed 'made the group visitor'
fi
if ! getent passwd visitor >/dev/null; then
  adduser -S -D -H -h /var/lib/visitor -s /sbin/nologin -G visitor -g 'Belvedere' visitor
  changed 'made the user visitor'
fi
if ! getent passwd visitor-build >/dev/null; then
  # An interrupted earlier run may have made the group.
  getent group visitor-build >/dev/null || addgroup -S visitor-build
  adduser -S -D -H -h /var/lib/visitor-build -s /sbin/nologin -G visitor-build \
    -g 'Belvedere build' visitor-build
  changed 'made the user visitor-build'
fi
case " $(id -nG caddy) " in
*' visitor '*) ;;
*)
  addgroup caddy visitor
  changed 'added caddy to the group visitor'
  ;;
esac

folder /var/lib/visitor visitor:visitor 0700
folder /var/lib/visitor-build visitor-build:visitor-build 0700
folder /var/lib/visitor-update root:root 0755
folder /etc/visitor root:root 0755
folder /etc/visitor/tls root:caddy 0750
folder "$releases" root:root 0755
folder /var/log/caddy caddy:caddy 0750

# The seed files. Settings and deploy key are root's alone; Caddy reads
# the certificate's key through its group.
before=$changes
seeded visitor.env /etc/visitor/visitor.env root:root 0600
# The steps below read it.
[ -f /etc/visitor/visitor.env ] || write /etc/visitor/visitor.env root:root 0600 </dev/null
# A changed file is marked for its service's restart below. The mark is in
# /run, which a reboot empties as it restarts everything: a run that stops
# before the restart leaves it, so the next run restarts the service even
# though it finds its files unchanged.
[ "$changes" = "$before" ] || : >/run/visitor-provision-visitor
before=$changes
if [ -f "$seed/cert.pem" ] || [ -f "$seed/key.pem" ] || [ -f /etc/visitor/tls/cert.pem ]; then
  # The resulting certificate and key must match, or neither is replaced:
  # Caddy does not start with a mismatched pair.
  pair_cert=/etc/visitor/tls/cert.pem
  pair_key=/etc/visitor/tls/key.pem
  if [ -f "$seed/cert.pem" ]; then pair_cert=$seed/cert.pem; fi
  if [ -f "$seed/key.pem" ]; then pair_key=$seed/key.pem; fi
  { [ -f "$pair_cert" ] && [ -f "$pair_key" ]; } || die 'cert.pem and key.pem are both required'
  # Read separately, so two unreadable files never match. A key with a
  # password is rejected without a prompt.
  cert_key=$(openssl x509 -in "$pair_cert" -noout -pubkey 2>/dev/null) ||
    die 'cert.pem is not a certificate in PEM'
  key_key=$(openssl pkey -in "$pair_key" -passin pass: -pubout 2>/dev/null) ||
    die 'key.pem is not a private key in PEM without a password'
  [ "$(printf '%s\n' "$cert_key" | openssl pkey -pubin -outform DER | sha256sum)" = \
    "$(printf '%s\n' "$key_key" | openssl pkey -pubin -outform DER | sha256sum)" ] ||
    die 'cert.pem and key.pem do not match'
  seeded cert.pem /etc/visitor/tls/cert.pem root:caddy 0640
  seeded key.pem /etc/visitor/tls/key.pem root:caddy 0640
else
  # A self-signed certificate for the host name, the settings' address and
  # each IP address, so TLS works at once; the TLS Certificate page
  # replaces it.
  names="DNS:$(hostname),DNS:localhost,IP:127.0.0.1"
  named=$(sed -n 's|^VISITOR_BASE_URL=https://\([^/:]*\).*|\1|p' /etc/visitor/visitor.env)
  case $named in
  '' | *[!A-Za-z0-9.-]*) ;;
  *) names="$names,DNS:$named" ;;
  esac
  for address in $(ip -4 -o addr show | awk '$2 != "lo" {print $4}' | cut -d/ -f1); do
    names="$names,IP:$address"
  done
  made=$(mktemp -d)
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 730 \
    -subj "/CN=$(hostname)" -addext "subjectAltName=$names" \
    -addext 'basicConstraints=critical,CA:FALSE' -addext 'keyUsage=digitalSignature' \
    -addext 'extendedKeyUsage=serverAuth' \
    -keyout "$made/key.pem" -out "$made/cert.pem" 2>"$scratch" || {
    cat "$scratch" >&2
    die 'no certificate could be made'
  }
  # The key first: this branch runs when no certificate exists, so a run
  # cut short between the two files is followed by one that makes a new
  # pair.
  put "$made/key.pem" /etc/visitor/tls/key.pem root:caddy 0640
  put "$made/cert.pem" /etc/visitor/tls/cert.pem root:caddy 0640
  rm -rf "$made"
fi
[ "$changes" = "$before" ] || : >/run/visitor-provision-caddy
seeded deploy_key /etc/visitor/deploy_key root:root 0600
seeded known_hosts /etc/visitor/known_hosts root:root 0644
[ -f /etc/visitor/known_hosts ] || put "$here/known_hosts" /etc/visitor/known_hosts root:root 0644
# The module proxy of a site that keeps its own. Only root reads the file:
# a URL can contain a password.
seeded goproxy /etc/visitor/goproxy root:root 0600
# The repository the kiosk follows (see the top). Only root reads the
# file: a URL can contain a password, which the update run refuses and the
# file then still holds.
origin=$(git -C "$here" remote get-url origin 2>/dev/null) || origin=
if [ -f "$seed/repository" ]; then
  put "$seed/repository" /etc/visitor/repository root:root 0600
elif [ ! -f /etc/visitor/repository ]; then
  if [ -n "$origin" ]; then
    # Not through a pipe, whose last command runs in a subshell, where the
    # change would not be counted.
    write /etc/visitor/repository root:root 0600 <<EOF
$origin
EOF
  fi
else
  if [ "$(stat -c '%U:%G %a' /etc/visitor/repository)" != 'root:root 600' ]; then
    chown root:root /etc/visitor/repository
    chmod 0600 /etc/visitor/repository
    changed 'closed /etc/visitor/repository to everyone but root'
  fi
  # Neither address is printed: a URL can contain a password.
  if [ -n "$origin" ] && [ "$origin" != "$(cat /etc/visitor/repository)" ]; then
    echo "provision: the kiosk follows the repository in /etc/visitor/repository, not this clone's: to change it, put the address in $seed/repository"
  fi
fi

# The update and backup schedules use the container's time zone: set it to
# the first site's, if the settings name one.
zone=$(sed -n 's/^VISITOR_SITES=[^=]*=\([^,]*\).*/\1/p' /etc/visitor/visitor.env)
if [ -n "$zone" ]; then
  [ -f "/usr/share/zoneinfo/$zone" ] ||
    die 'VISITOR_SITES in visitor.env names an unknown time zone'
  before=$changes
  link "/usr/share/zoneinfo/$zone" /etc/localtime
  if [ "$changes" != "$before" ] && rc-service crond status >/dev/null 2>&1; then
    rc-service --quiet crond restart
  fi
fi

# These links never change: the update run moves `current` and they follow.
link "$releases/current/visitor" /usr/local/bin/visitor
link "$releases/current/visitor.initd" /etc/init.d/visitor
link "$releases/current/Caddyfile" /etc/caddy/Caddyfile
link "$releases/current/visitor.logrotate" /etc/logrotate.d/visitor
link "$releases/current/visitor-update" /etc/periodic/daily/visitor-update

# A running service reads changed settings or certificate only after a
# restart, which this or an earlier run marked. The restarts hold the update
# run's lock so that two restarts never overlap; the services do not inherit
# it (9>&-), and it is released before the update run below needs it. A
# service that is not running reads the files when it starts.
if [ -f /run/visitor-provision-visitor ] || [ -f /run/visitor-provision-caddy ]; then
  exec 9>/run/visitor-update.lock
  chmod 0600 /run/visitor-update.lock
  waited=0
  until flock -n 9; do
    [ "$waited" -lt 600 ] ||
      die 'an update run or a web server change was in progress for ten minutes, so the services were not restarted: run this script again when it has ended'
    waited=$((waited + 2))
    sleep 2
  done
  for service in visitor caddy; do
    if [ -f "/run/visitor-provision-$service" ]; then
      if rc-service "$service" status >/dev/null 2>&1; then
        rc-service --quiet "$service" restart 9>&-
      fi
      rm -f "/run/visitor-provision-$service"
    fi
  done
  exec 9>&-
fi

# The update run fetches, builds, starts and checks the newest release and
# the web server. The first run uses the copy beside this script: no release
# exists yet.
# Only a completed provisioning enables the service, below: a repeated first
# one still names the next step.
[ -e /etc/runlevels/default/visitor ] || new=1
update=$releases/current/visitor-update
if [ ! -x "$update" ]; then
  update=$here/../update/visitor-update
  echo 'provision: the first update run builds the service, then the web server, which takes several minutes'
fi
ran=0
sh "$update" --now || ran=$?
if [ "$ran" = 75 ]; then
  # It gave up waiting for another run or a web server change, and did
  # nothing.
  die 'another update run or a web server change was in progress for ten minutes, so the update run did not start: run this script again when it has ended'
elif [ "$ran" != 0 ]; then
  tail -n 30 /var/log/visitor-update.log >&2
  # One part of a run can fail and the kiosk serve all the same.
  host=$(head -n 1 /etc/visitor/web/host 2>/dev/null | tr -cd 'A-Za-z0-9.-')
  curl --fail --silent --insecure --output /dev/null --max-time 5 \
    --connect-to '::127.0.0.1:' "https://${host:-localhost}/healthz" ||
    die 'the update run failed: /var/log/visitor-update.log ends as above'
  echo 'provision: the update run failed, as above, but the kiosk serves: the next update run tries again' >&2
fi

enabled crond
enabled caddy
enabled visitor
rc-service crond status >/dev/null 2>&1 || rc-service --quiet crond start

if [ "$changes" = 0 ]; then
  echo 'provision: nothing changed'
elif [ "$changes" = 1 ]; then
  echo 'provision: done, with the change above'
else
  echo "provision: done, with the $changes changes above"
fi
sed 's/^/provision: /' /var/lib/visitor-update/status
# Not the code itself, which would expire unseen in this output.
[ -z "${new:-}" ] || echo 'provision: next, set the Administrator password: visitor system setup'
