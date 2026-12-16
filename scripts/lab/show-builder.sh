#!/bin/sh
# Runs inside the builder, from /src, for scripts/lab/show. For the kept
# kiosk, the builder plays the role that GitHub and the internal PKI play for
# a real one. It keeps both in their own folder and under their own user, so
# that an end-to-end run, which re-creates its own every time, leaves them
# untouched.
#
#   show-builder.sh prepare VMID ADDRESS NAME   a certificate authority, the kiosk's certificate
#                                               for NAME, a repository and its read-only key
#   show-builder.sh release                     commits the working tree as the next release on
#                                               main; prints its tag
set -eu
show=/srv/show

as_git() {
  su show-git -s /bin/sh -c "cd $show/work && $1"
}

case $1 in
prepare)
  rm -rf "$show"
  mkdir -p "$show/pki" "$show/seed"
  printf '%s\n' "$2" >"$show/kiosk"
  printf '%s\n' "$4" >"$show/name"

  # The certificate authority and the certificate stay valid for as long as
  # a kept kiosk may exist.
  openssl req -quiet -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 730 \
    -subj '/CN=visitor-kiosk lab authority, for the kept kiosk' -addext 'basicConstraints=critical,CA:TRUE' \
    -keyout "$show/pki/ca.key" -out "$show/pki/ca.pem" 2>/dev/null
  openssl req -quiet -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=$4" -addext "subjectAltName=DNS:$4" \
    -keyout "$show/seed/key.pem" -out "$show/pki/kiosk.csr" 2>/dev/null
  openssl x509 -req -in "$show/pki/kiosk.csr" -CA "$show/pki/ca.pem" -CAkey "$show/pki/ca.key" \
    -CAcreateserial -copy_extensions copy -days 365 -out "$show/seed/cert.pem" 2>/dev/null

  # The repository, and the only key that can access it: read-only.
  id show-git >/dev/null 2>&1 || useradd --create-home --shell /bin/sh show-git
  ssh-keygen -q -t ed25519 -N '' -C visitor-kiosk-lab-show -f "$show/seed/deploy_key"
  mkdir -p /home/show-git/.ssh
  printf 'command="git-upload-pack %s/visitor.git",restrict %s\n' "$show" \
    "$(cat "$show/seed/deploy_key.pub")" >/home/show-git/.ssh/authorized_keys
  rm "$show/seed/deploy_key.pub"
  mkdir "$show/visitor.git" "$show/work"
  chown -R show-git:show-git /home/show-git/.ssh "$show/visitor.git" "$show/work"
  chmod 700 /home/show-git/.ssh
  as_git "git init --quiet --bare --initial-branch=main $show/visitor.git &&
    git init --quiet --initial-branch=main &&
    git config user.name lab && git config user.email lab@lab.test &&
    git remote add origin $show/visitor.git"

  printf '%s %s\n' "$3" "$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >"$show/seed/known_hosts"
  printf 'show-git@%s:%s/visitor.git\n' "$3" "$show" >"$show/seed/repository"
  cat >"$show/seed/visitor.env" <<EOF
VISITOR_BASE_URL=https://$4
VISITOR_SITES=LAB=America/New_York,ANNEX=America/Chicago
VISITOR_RETENTION_DAYS=365
EOF
  ;;
release)
  find "$show/work" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
  cp -a /src/. "$show/work/"
  chown -R show-git:show-git "$show/work"
  as_git 'git add --all'
  last=$(as_git 'git tag --list' | sort -t. -k2,2n | tail -n 1)
  # A tree identical to the last release is not released again.
  if [ -n "$last" ] && as_git 'git diff --cached --quiet'; then
    printf '%s\n' "$last"
    exit 0
  fi
  last=${last#v0.}
  tag=v0.$((${last%.0} + 1)).0
  as_git "git commit --quiet --message 'The working tree' &&
    git tag --annotate --message $tag $tag && git push --quiet origin main $tag"
  printf '%s\n' "$tag"
  ;;
*)
  echo "show-builder: unknown command $1" >&2
  exit 1
  ;;
esac
