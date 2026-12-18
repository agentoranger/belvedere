#!/bin/sh
# What the builder prepares for a kiosk that follows a repository in the
# builder, the way a real kiosk follows a private repository on GitHub.
# Sourced by e2e-builder.sh and show-builder.sh, which run inside the
# builder. Never run.

# repository_for FOLDER USER ADDRESS: makes an empty bare repository,
# FOLDER/visitor.git, and a work tree to commit from, FOLDER/work. USER owns
# both, and is created if needed. It makes the only key that can read the
# repository over SSH. The key cannot write: whatever command its holder
# requests, the server runs git-upload-pack, which only sends. It writes
# what an operator would put in the seed folder, FOLDER/seed, which must
# exist: the key, the builder's host key for ADDRESS, and the repository's
# address.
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
    git config user.name lab && git config user.email lab@lab.test &&
    git remote add origin $1/visitor.git"
  printf '%s %s\n' "$3" "$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" >"$1/seed/known_hosts"
  printf '%s@%s:%s/visitor.git\n' "$2" "$3" "$1" >"$1/seed/repository"
}

# settings_for FOLDER HOSTNAME: writes the settings file of the seed folder,
# for a kiosk that is reached under HOSTNAME.
settings_for() {
  cat >"$1/seed/visitor.env" <<EOF
VISITOR_BASE_URL=https://$2
VISITOR_SITES=LAB=America/New_York,ANNEX=America/Chicago
VISITOR_RETENTION_DAYS=365
EOF
}
