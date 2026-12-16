#!/bin/sh
# Runs inside the builder, from /src, for the end-to-end run. The builder
# simulates everything around the kiosk: GitHub (a bare repository that one
# key can read but never write over SSH, and that anyone can read over HTTP),
# the internal PKI (a disposable certificate authority), Entra ID (the
# stand-in identity provider), a mail server and a syslog collector
# (stand-ins that store what they receive), and the people (the driver).
#
#   e2e-builder.sh prepare ADDRESS     everything above, with v0.1.0 on main
#   e2e-builder.sh broken TAG          a release on main that cannot start
#   e2e-builder.sh fixed TAG           a revert to the commit before it, on main
#   e2e-builder.sh side TAG            a release tag that is on no commit of main
#   e2e-builder.sh stop                ends every stand-in and any running scene
set -eu
lab=/srv/e2e

as_git() {
  su git -s /bin/sh -c "cd $lab/work && $1"
}

# certificate NAME DAYS: creates a key and a certificate for NAME.lab.test,
# signed by the lab's certificate authority.
certificate() {
  openssl req -quiet -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$1.lab.test" -addext "subjectAltName=DNS:$1.lab.test" \
    -keyout "$lab/pki/$1.key" -out "$lab/pki/$1.csr" 2>/dev/null
  openssl x509 -req -in "$lab/pki/$1.csr" -CA "$lab/pki/ca.pem" -CAkey "$lab/pki/ca.key" \
    -CAcreateserial -copy_extensions copy -days "$2" -out "$lab/pki/$1.pem" 2>/dev/null
}

stop() {
  # A scene still running when the run ended: its driver would keep
  # requesting a kiosk that no longer exists until its timeout.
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

  openssl req -quiet -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 3 \
    -subj '/CN=visitor-kiosk lab authority' -addext 'basicConstraints=critical,CA:TRUE' \
    -keyout "$lab/pki/ca.key" -out "$lab/pki/ca.pem" 2>/dev/null
  certificate idp 3
  certificate ad 3
  certificate visitor 90
  # A second certificate for the kiosk, close enough to expiry to be flagged.
  cp "$lab/pki/visitor.pem" "$lab/pki/visitor-long.pem"
  cp "$lab/pki/visitor.key" "$lab/pki/visitor-long.key"
  certificate visitor 10
  mv "$lab/pki/visitor.pem" "$lab/pki/visitor-short.pem"
  mv "$lab/pki/visitor.key" "$lab/pki/visitor-short.key"

  # The same two certificates in the formats an Administrator gets from other
  # tools: a password-protected PFX, and a PEM file with the bag attributes
  # that OpenSSL writes around each of its parts.
  printf '%s' "$(openssl rand -hex 12)" >"$lab/state/pfx-password"
  openssl pkcs12 -export -inkey "$lab/pki/visitor-short.key" -in "$lab/pki/visitor-short.pem" \
    -certfile "$lab/pki/ca.pem" -passout "file:$lab/state/pfx-password" -out "$lab/state/short.pfx"
  openssl pkcs12 -export -inkey "$lab/pki/visitor-long.key" -in "$lab/pki/visitor-long.pem" \
    -certfile "$lab/pki/ca.pem" -passout pass:x -out "$lab/state/long.pfx"
  openssl pkcs12 -in "$lab/state/long.pfx" -passin pass:x -nodes -out "$lab/state/long.pem" 2>/dev/null
  grep -q 'Bag Attributes' "$lab/state/long.pem"

  # The repository, and the only key that can read it: whatever command the
  # key's holder requests, the server runs git-upload-pack, which only ever
  # sends.
  id git >/dev/null 2>&1 || useradd --create-home --shell /bin/sh git
  ssh-keygen -q -t ed25519 -N '' -C visitor-kiosk-lab-deploy -f "$lab/seed/deploy_key"
  mkdir -p /home/git/.ssh
  printf 'command="git-upload-pack %s/visitor.git",restrict %s\n' "$lab" \
    "$(cat "$lab/seed/deploy_key.pub")" >/home/git/.ssh/authorized_keys
  rm "$lab/seed/deploy_key.pub"
  mkdir "$lab/visitor.git" "$lab/work"
  cp -a /src/. "$lab/work/"
  chown -R git:git /home/git/.ssh "$lab/visitor.git" "$lab/work"
  chmod 700 /home/git/.ssh
  # Over HTTP the repository is read as plain files: each push writes the two
  # index files that such a client starts from.
  as_git "git init --quiet --bare --initial-branch=main $lab/visitor.git &&
    printf '#!/bin/sh\nexec git update-server-info\n' >$lab/visitor.git/hooks/post-update &&
    chmod +x $lab/visitor.git/hooks/post-update &&
    git init --quiet --initial-branch=main &&
    git config user.name lab && git config user.email lab@lab.test &&
    git remote add origin $lab/visitor.git &&
    git add --all && git commit --quiet --message 'The working tree' &&
    git tag --annotate --message v0.1.0 v0.1.0 &&
    git push --quiet origin main v0.1.0"

  # What the operator would put in the seed folder.
  printf '%s %s\n' "$2" "$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >"$lab/seed/known_hosts"
  printf 'git@%s:%s/visitor.git\n' "$2" "$lab" >"$lab/seed/repository"
  # The password the first account chooses in place of the default.
  printf '%s' "$(openssl rand -hex 12)" >"$lab/state/admin-password"
  # The people in the directory share one password; the account the kiosk
  # uses to read the directory has its own.
  printf '%s' "$(openssl rand -hex 12)" >"$lab/state/directory-password"
  printf '%s' "$(openssl rand -hex 12)" >"$lab/state/reader-password"
  cat >"$lab/seed/visitor.env" <<EOF
VISITOR_BASE_URL=https://visitor.lab.test
VISITOR_SITES=LAB=America/New_York,ANNEX=America/Chicago
VISITOR_RETENTION_DAYS=365
EOF

  # The driver is built once and plays every part.
  go build -o "$lab/driver" ./scripts/lab/driver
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
stop)
  stop
  ;;
*)
  echo "e2e-builder: unknown command $1" >&2
  exit 1
  ;;
esac
