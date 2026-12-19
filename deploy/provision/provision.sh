#!/bin/sh
# Provisions an empty Alpine container into a running kiosk. Run it as root,
# in the container, from a clone of the repository or from a copy of its
# deploy/ folder:
#
#   sh deploy/provision/provision.sh [seed folder]
#
# It has no other prerequisites. The first run from a clone records the
# repository the clone came from, and the kiosk follows that repository;
# without a clone it follows the project's own. A later run does not change
# the record: to move a kiosk to another repository, put the address in
# `repository` in the seed folder. The container creates a self-signed
# certificate, and every other setting is made on the staff pages after the
# first sign-in.
#
# The seed folder (default /root/visitor-seed) is optional. It holds the
# files an operator wants in place before anyone signs in:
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
#
# The script is idempotent: every step checks the current state first. A
# later run needs the seed folder only for the files that are to change.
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

# put SOURCE TARGET OWNER:GROUP MODE: installs a file unless the target
# already has the same content, owner and mode. The file is written under a
# name beside the target and renamed, so that a run cut short leaves the
# target as it was or whole, never a part of it.
put() {
  if cmp -s "$1" "$2" && [ "$(stat -c '%U:%G %a' "$2")" = "$3 ${4#0}" ]; then
    return 0
  fi
  install -o "${3%:*}" -g "${3#*:}" -m "$4" "$1" "$2.new"
  mv -f "$2.new" "$2"
  changed "installed $2"
}

# write TARGET OWNER:GROUP MODE: installs the text on its standard input,
# as put installs a file.
write() {
  cat >"$scratch"
  put "$scratch" "$@"
}

# seeded NAME TARGET OWNER:GROUP MODE: installs a file from the seed folder.
# If the seed folder lacks the file, an earlier run must have installed it.
seeded() {
  if [ -f "$seed/$1" ]; then
    put "$seed/$1" "$2" "$3" "$4"
  elif [ ! -f "$2" ]; then
    die "$seed/$1 is missing"
  fi
}

# link TARGET NAME: makes NAME a symlink to TARGET unless it already is one.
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

# enabled SERVICE: adds the service to the default runlevel, so it starts
# with the container.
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

# The scratch file holds the text that write installs, and what openssl
# says when it fails. The shell runs the EXIT trap when it exits, but not
# when a signal kills it, so the signals are turned into an exit.
scratch=$(mktemp)
made=
trap 'rm -rf "$scratch" "$made"' EXIT
trap 'exit 1' HUP INT TERM

# The container tracks Alpine's latest stable release. The update run's
# upgrade installs the next release, and no file here names a version.
write /etc/apk/repositories root:root 0644 <<'EOF'
https://dl-cdn.alpinelinux.org/alpine/latest-stable/main
https://dl-cdn.alpinelinux.org/alpine/latest-stable/community
EOF
apk update --quiet

# Caddy is the web server. Go and git build each release. The SSH and SMB
# clients transfer the backups an admin may set up. curl and openssl run the
# update run's checks. The time zone data lets the update run use the
# site's time zone.
missing=
for package in caddy go git openssh-client-default openssh-keygen samba-client \
  curl openssl logrotate tzdata; do
  apk info --quiet --installed "$package" || missing="$missing $package"
done
if [ -n "$missing" ]; then
  # Upgrade the system before adding packages. If no package is missing,
  # the update run at the end of this script does the upgrade.
  apk upgrade --available --quiet
  # shellcheck disable=SC2086
  apk add --quiet $missing
  changed "installed the packages:$missing"
fi

# Two users without a shell or a password. The service owns only its data;
# the build user owns only its work folder. Caddy joins the service's group,
# which gives it access to the socket.
if ! getent group visitor >/dev/null; then
  addgroup -S visitor
  changed 'made the group visitor'
fi
if ! getent passwd visitor >/dev/null; then
  adduser -S -D -H -h /var/lib/visitor -s /sbin/nologin -G visitor -g 'Belvedere' visitor
  changed 'made the user visitor'
fi
if ! getent passwd visitor-build >/dev/null; then
  # The group may exist from an earlier run that was interrupted after
  # creating it.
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

# Install the files the operator supplied, if any. The settings and a deploy
# key are readable only by root. Caddy, which does not run as root, reads
# the certificate's key through its group.
before=$changes
if [ -f "$seed/visitor.env" ]; then
  put "$seed/visitor.env" /etc/visitor/visitor.env root:root 0600
elif [ ! -f /etc/visitor/visitor.env ]; then
  # Create an empty file, so that the steps below that read it find one.
  write /etc/visitor/visitor.env root:root 0600 </dev/null
fi
settings_changed=$((changes - before))
before=$changes
if [ -f "$seed/cert.pem" ] || [ -f "$seed/key.pem" ] || [ -f /etc/visitor/tls/cert.pem ]; then
  # The certificate and key as they will be after this run must match, or
  # neither is replaced: the web server does not start with a key that
  # belongs to another certificate.
  pair_cert=/etc/visitor/tls/cert.pem
  pair_key=/etc/visitor/tls/key.pem
  if [ -f "$seed/cert.pem" ]; then pair_cert=$seed/cert.pem; fi
  if [ -f "$seed/key.pem" ]; then pair_key=$seed/key.pem; fi
  { [ -f "$pair_cert" ] && [ -f "$pair_key" ]; } || die 'cert.pem and key.pem are both required'
  # Read each file separately, so that two unreadable files never count as
  # a matching pair. A password-protected key is rejected without a prompt.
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
  # No certificate was supplied: the container creates a self-signed one
  # for its host name, the address in the settings if there is one, and
  # each of its IP addresses. TLS works from the first minute, and the
  # TLS Certificate page replaces the certificate.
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
  # The key first: this branch is chosen by the absence of a certificate,
  # so a run cut short between the two files is followed by a run that
  # makes a new pair, not by one that finds a certificate without its key.
  put "$made/key.pem" /etc/visitor/tls/key.pem root:caddy 0640
  put "$made/cert.pem" /etc/visitor/tls/cert.pem root:caddy 0640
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
# The repository the kiosk follows: the one named in the seed folder, else
# the one this script was cloned from, which the first run records. Without
# either, the update run uses the project's own repository. The file is
# readable only by root, because a URL can contain a password.
origin=$(git -C "$here" remote get-url origin 2>/dev/null) || origin=
if [ -f "$seed/repository" ]; then
  put "$seed/repository" /etc/visitor/repository root:root 0600
elif [ ! -f /etc/visitor/repository ]; then
  if [ -n "$origin" ]; then
    # From a here-document and not through a pipe, whose last command the
    # shell runs as a process of its own: the change would not be counted.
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
  # A later run does not move the kiosk to the repository of the clone it
  # is run from. It says so, without printing either address.
  if [ -n "$origin" ] && [ "$origin" != "$(cat /etc/visitor/repository)" ]; then
    echo "provision: the kiosk follows the repository in /etc/visitor/repository, not this clone's: to change it, put the address in $seed/repository"
  fi
fi

# The update run's schedule uses the container's time zone. If the settings
# file names a first site, set the time zone to that site's, which the
# backup schedule also uses. Otherwise leave the time zone as it is.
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

# The system reaches the active release through these symlinks, which never
# change again: the update run moves `current`, and every link follows it.
link "$releases/current/visitor" /usr/local/bin/visitor
link "$releases/current/visitor.initd" /etc/init.d/visitor
link "$releases/current/Caddyfile" /etc/caddy/Caddyfile
link "$releases/current/visitor.logrotate" /etc/logrotate.d/visitor
link "$releases/current/visitor-update" /etc/periodic/daily/visitor-update

# A running service reads changed settings or a changed certificate only
# after a restart. On a first run no service is running yet. The restart
# takes the update run's lock, as the update run does for its own restarts,
# so that two restarts never overlap. The service does not inherit the lock
# (9>&-), and the lock is released before the update run below needs it.
if [ "$settings_changed" != 0 ] && rc-service visitor status >/dev/null 2>&1; then
  exec 9>/run/visitor-update.lock
  waited=0
  until flock -n 9; do
    [ "$waited" -lt 300 ] ||
      die 'an update run or a web server change was in progress for five minutes, so the service was not restarted: run this script again when it has ended'
    waited=$((waited + 2))
    sleep 2
  done
  rc-service --quiet visitor restart 9>&-
  exec 9>&-
fi
if [ "$certificate_changed" != 0 ] && rc-service caddy status >/dev/null 2>&1; then
  rc-service --quiet caddy restart
fi

# The update run does the rest, as it does on its schedule: it fetches the
# repository, builds the newest release, starts it and runs its health
# check. The first run uses the copy next to this script, because no
# release with its own copy has been built yet.
update=$releases/current/visitor-update
[ -x "$update" ] || update=$here/../update/visitor-update
ran=0
sh "$update" --now || ran=$?
if [ "$ran" = 75 ]; then
  # The run waited for another run, a scheduled one for example, or for a
  # web server change, and gave up. Nothing failed, and nothing of this
  # run happened either.
  die 'another update run or a web server change was in progress for five minutes, so the update run did not start: run this script again when it has ended'
elif [ "$ran" != 0 ]; then
  tail -n 30 /var/log/visitor-update.log >&2
  die 'the update run failed: /var/log/visitor-update.log ends as above'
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
