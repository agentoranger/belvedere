#!/bin/sh
# Takes an empty Alpine container to a serving kiosk. Run it as root, in the
# container, from a clone of the repository or from a copy of its deploy/
# folder:
#
#   sh deploy/provision/provision.sh [seed folder]
#
# It needs nothing else. Run from a clone, the kiosk follows the repository
# the clone came from; otherwise it follows the project's own. The container
# makes a certificate that vouches for itself, and everything else is set on
# the staff pages after the first sign-in.
#
# The seed folder (/root/visitor-seed unless named) is optional, and holds
# what an operator wants in place before anyone signs in:
#
#   cert.pem      the certificate, with its chain
#   key.pem       the certificate's key
#   visitor.env   the address, the sites and the retention period, one
#                 KEY=value a line (docs/DESIGN.md, "Configuration")
#   repository    the repository's URL, when it is not the clone's
#   deploy_key    an SSH key that reads the repository, for one that is
#                 private and read over SSH
#   known_hosts   that repository host's key, when it is not GitHub
#
# Running it again changes nothing: every step first looks at what is there.
# A later run needs the seed folder only for the files that are to change.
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

# put SOURCE TARGET OWNER:GROUP MODE: installs a file unless the target is
# that file already, with that owner and mode.
put() {
  if cmp -s "$1" "$2" && [ "$(stat -c '%U:%G %a' "$2")" = "$3 ${4#0}" ]; then
    return 0
  fi
  install -o "${3%:*}" -g "${3#*:}" -m "$4" "$1" "$2"
  changed "installed $2"
}

# seeded NAME TARGET OWNER:GROUP MODE: installs a file of the seed folder.
# Without one, an earlier run has to have installed it.
seeded() {
  if [ -f "$seed/$1" ]; then
    put "$seed/$1" "$2" "$3" "$4"
  elif [ ! -f "$2" ]; then
    die "$seed/$1 is missing"
  fi
}

# link TARGET NAME: makes NAME a link to TARGET unless it is one.
link() {
  if [ "$(readlink "$2" 2>/dev/null || true)" != "$1" ]; then
    ln -sfn "$1" "$2"
    changed "linked $2"
  fi
}

# folder PATH OWNER:GROUP MODE
folder() {
  [ -d "$1" ] || changed "made $1"
  install -d -o "${2%:*}" -g "${2#*:}" -m "$3" "$1"
}

# enabled SERVICE: starts the service with the container from now on.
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

# The container follows Alpine's newest stable release, so the next one
# arrives by the update run's upgrade and no file here ever names a version.
scratch=$(mktemp)
made=
trap 'rm -rf "$scratch" "$made"' EXIT
cat >"$scratch" <<'EOF'
https://dl-cdn.alpinelinux.org/alpine/latest-stable/main
https://dl-cdn.alpinelinux.org/alpine/latest-stable/community
EOF
put "$scratch" /etc/apk/repositories root:root 0644
apk update --quiet

# Caddy serves, Go and git build each release, the SSH and SMB clients carry
# the backups an admin may set up, curl and openssl are the update run's
# checks, and the time zone data puts the update run on the site's clock.
missing=
for package in caddy go git openssh-client-default openssh-keygen samba-client \
  curl openssl logrotate tzdata; do
  apk info --quiet --installed "$package" || missing="$missing $package"
done
if [ -n "$missing" ]; then
  # A package is added to a system that is current. Where none is missing,
  # the update run this ends with is what upgrades.
  apk upgrade --available --quiet
  # shellcheck disable=SC2086
  apk add --quiet $missing
  changed "installed the packages:$missing"
fi

# Two users without a shell or a password. The service owns its data and
# nothing else; the build user owns its work folder and nothing else. Caddy
# joins the service's group, which is what lets it reach the socket.
if ! getent group visitor >/dev/null; then
  addgroup -S visitor
  changed 'made the group visitor'
fi
if ! getent passwd visitor >/dev/null; then
  adduser -S -D -H -h /var/lib/visitor -s /sbin/nologin -G visitor -g 'Belvedere' visitor
  changed 'made the user visitor'
fi
if ! getent passwd visitor-build >/dev/null; then
  # The group may be there from a run that was cut short after it.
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

# What the operator brought, if anything. The settings and a deploy key are
# root's alone; Caddy, which does not run as root, reads the certificate's
# key through its group.
before=$changes
if [ -f "$seed/visitor.env" ]; then
  put "$seed/visitor.env" /etc/visitor/visitor.env root:root 0600
elif [ ! -f /etc/visitor/visitor.env ]; then
  # What reads the file further down finds one, with nothing in it.
  : >"$scratch"
  put "$scratch" /etc/visitor/visitor.env root:root 0600
fi
settings_changed=$((changes - before))
before=$changes
if [ -f "$seed/cert.pem" ] || [ -f "$seed/key.pem" ] || [ -f /etc/visitor/tls/cert.pem ]; then
  # The two files as they will be after this run are one pair, or neither
  # is replaced: the web server does not start on a key that is another's.
  pair_cert=/etc/visitor/tls/cert.pem
  pair_key=/etc/visitor/tls/key.pem
  if [ -f "$seed/cert.pem" ]; then pair_cert=$seed/cert.pem; fi
  if [ -f "$seed/key.pem" ]; then pair_key=$seed/key.pem; fi
  { [ -f "$pair_cert" ] && [ -f "$pair_key" ]; } || die 'the certificate needs its key, and the key its certificate: cert.pem and key.pem'
  # Each side is read by itself: two files that cannot be read are no pair,
  # and a key under a password is refused and not asked about.
  cert_key=$(openssl x509 -in "$pair_cert" -noout -pubkey 2>/dev/null) ||
    die 'cert.pem is not a certificate in PEM'
  key_key=$(openssl pkey -in "$pair_key" -passin pass: -pubout 2>/dev/null) ||
    die 'key.pem is not a private key in PEM without a password'
  [ "$(printf '%s\n' "$cert_key" | openssl pkey -pubin -outform DER | sha256sum)" = \
    "$(printf '%s\n' "$key_key" | openssl pkey -pubin -outform DER | sha256sum)" ] ||
    die 'cert.pem and key.pem are not one pair: the key belongs to another certificate'
  seeded cert.pem /etc/visitor/tls/cert.pem root:caddy 0640
  seeded key.pem /etc/visitor/tls/key.pem root:caddy 0640
else
  # No certificate was brought: the container makes one that vouches for
  # itself, for its name, the address in the settings if there is one, and
  # each address it has. It encrypts from the first minute, and the
  # TLS Certificate page replaces it.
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
  put "$made/cert.pem" /etc/visitor/tls/cert.pem root:caddy 0640
  put "$made/key.pem" /etc/visitor/tls/key.pem root:caddy 0640
  rm -rf "$made"
fi
certificate_changed=$((changes - before))
if [ -f "$seed/deploy_key" ]; then
  put "$seed/deploy_key" /etc/visitor/deploy_key root:root 0600
fi
if [ -f "$seed/known_hosts" ]; then
  put "$seed/known_hosts" /etc/visitor/known_hosts root:root 0644
elif [ ! -f /etc/visitor/known_hosts ]; then
  put "$here/known_hosts" /etc/visitor/known_hosts root:root 0644
fi
# The repository the kiosk follows: the one the seed names, else the one
# this script was cloned from. Without either the update run knows the
# project's own. The file is root's alone: an address can hold a password.
if [ -f "$seed/repository" ]; then
  put "$seed/repository" /etc/visitor/repository root:root 0600
elif [ ! -f /etc/visitor/repository ] && origin=$(git -C "$here" remote get-url origin 2>/dev/null) && [ -n "$origin" ]; then
  printf '%s\n' "$origin" >"$scratch"
  put "$scratch" /etc/visitor/repository root:root 0600
elif [ -f /etc/visitor/repository ] && [ "$(stat -c '%U:%G %a' /etc/visitor/repository)" != 'root:root 600' ]; then
  chown root:root /etc/visitor/repository
  chmod 0600 /etc/visitor/repository
  changed 'closed /etc/visitor/repository to everyone but root'
fi

# The update run's schedule is read on the container's clock, which is set
# to the first site's time zone where the settings file names one, the one
# a backup schedule is read in too. Without one the clock stays as it is.
zone=$(sed -n 's/^VISITOR_SITES=[^=]*=\([^,]*\).*/\1/p' /etc/visitor/visitor.env)
if [ -n "$zone" ]; then
  [ -f "/usr/share/zoneinfo/$zone" ] ||
    die "VISITOR_SITES in visitor.env names a time zone that Alpine does not know"
  before=$changes
  link "/usr/share/zoneinfo/$zone" /etc/localtime
  if [ "$changes" != "$before" ] && rc-service crond status >/dev/null 2>&1; then
    rc-service --quiet crond restart
  fi
fi

# The system reaches a release through these links and never changes them
# again: the update run moves `current`, and everything follows.
link "$releases/current/visitor" /usr/local/bin/visitor
link "$releases/current/visitor.initd" /etc/init.d/visitor
link "$releases/current/Caddyfile" /etc/caddy/Caddyfile
link "$releases/current/visitor.logrotate" /etc/logrotate.d/visitor
link "$releases/current/visitor-update" /etc/periodic/daily/visitor-update

# Settings or a certificate that changed under a running service take a
# restart to be read. On a first run nothing runs yet.
if [ "$settings_changed" != 0 ] && rc-service visitor status >/dev/null 2>&1; then
  rc-service --quiet visitor restart
fi
if [ "$certificate_changed" != 0 ] && rc-service caddy status >/dev/null 2>&1; then
  rc-service --quiet caddy restart
fi

# The update run does the rest, as it will on its schedule: it fetches the
# repository, builds the newest release, starts it and asks it for its
# health. The first run uses the copy beside this script, since the release
# that brings its own is not built yet.
update=$releases/current/visitor-update
[ -x "$update" ] || update=$here/../update/visitor-update
if ! sh "$update" --now; then
  tail -n 30 /var/log/visitor-update.log >&2
  die 'the update run failed: the lines above are the end of /var/log/visitor-update.log'
fi

enabled crond
enabled caddy
enabled visitor
rc-service crond status >/dev/null 2>&1 || rc-service --quiet crond start

if [ "$changes" = 0 ]; then
  echo 'provision: nothing changed'
else
  echo "provision: done, with the $changes changes above"
fi
sed 's/^/provision: /' /var/lib/visitor-update/status
