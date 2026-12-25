#!/bin/sh
# A repository in the builder for a kiosk to follow, as a real kiosk
# follows a private repository on GitHub. Sourced inside the builder by
# e2e-builder.sh and show-builder.sh; never run.

# repository_for FOLDER USER ADDRESS: makes FOLDER/visitor.git (bare) and
# FOLDER/work, owned by USER (created if needed), and a read-only deploy
# key: whatever its holder asks, the server runs git-upload-pack. It writes
# the seed files into the existing FOLDER/seed: the key, the builder's host
# key for ADDRESS, and the repository's address.
repository_for() {
  id "$2" >/dev/null 2>&1 || useradd --create-home --shell /bin/sh "$2"
  ssh-keygen -q -t ed25519 -N '' -C "visitor-kiosk-lab-$2" -f "$1/seed/deploy_key"
  mkdir -p "/home/$2/.ssh"
  printf 'command="git-upload-pack %s/visitor.git",restrict %s\n' "$1" \
    "$(cat "$1/seed/deploy_key.pub")" >"/home/$2/.ssh/authorized_keys"
  rm "$1/seed/deploy_key.pub"
  mkdir "$1/visitor.git" "$1/work"
  chown -R "$2:$2" "/home/$2/.ssh" "$1/visitor.git" "$1/work"
  chmod 700 "/home/$2/.ssh"
  su "$2" -s /bin/sh -c "cd $1/work &&
    git init --quiet --bare --initial-branch=main $1/visitor.git &&
    git init --quiet --initial-branch=main &&
    git config user.name lab && git config user.email lab@lab.test && git config core.compression 1 &&
    git remote add origin $1/visitor.git"
  printf '%s %s\n' "$3" "$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >"$1/seed/known_hosts"
  printf '%s@%s:%s/visitor.git\n' "$2" "$3" "$1" >"$1/seed/repository"
}

# settings_for FOLDER HOSTNAME: writes the seed's visitor.env.
settings_for() {
  cat >"$1/seed/visitor.env" <<EOF
VISITOR_BASE_URL=https://$2
VISITOR_SITES=LAB=America/New_York,ANNEX=America/Chicago
VISITOR_RETENTION_DAYS=365
EOF
}
