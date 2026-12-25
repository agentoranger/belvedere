#!/bin/sh
# Shared functions of the lab harness. Sourced, never run.
#
# The harness drives one Proxmox host through its API, and works inside its
# containers over SSH (the API cannot run a command in one). Its safety
# limits live here: the host allow-list and pinned certificate (lab_init),
# and the VMID range and tag (lab_owned), checked before any container is
# changed or destroyed.

LAB_TAG=visitor-kiosk-lab
LAB_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# A git worktree uses the main tree's .env.lab and .lab, so it tests its own
# tree with the same lab.
LAB_MAIN_TREE=$LAB_ROOT
if lab_common=$(cd "$LAB_ROOT" && git rev-parse --git-common-dir 2>/dev/null); then
  LAB_MAIN_TREE=$(cd "$LAB_ROOT" && cd "$lab_common/.." && pwd)
fi
LAB_STATE=$LAB_MAIN_TREE/.lab
LAB_KEY=$LAB_STATE/id_ed25519

die() {
  printf 'lab: %s\n' "$*" >&2
  exit 1
}

say() {
  printf 'lab: %s\n' "$*" >&2
}

# lab_turn waits until no other harness command runs, in any worktree. They
# share the builder's /src, and two at once would overwrite each other's
# tree and starve the tests of processor time. The lock is a folder holding
# its command's PID; a killed command's lock is taken over.
lab_turn() {
  mkdir -p "$LAB_STATE"
  turn_told=
  until mkdir "$LAB_STATE/turn" 2>/dev/null; do
    turn_holder=$(cat "$LAB_STATE/turn/pid" 2>/dev/null) || turn_holder=
    # The mv decides which of several waiting commands takes over.
    if [ -n "$turn_holder" ] && ! kill -0 "$turn_holder" 2>/dev/null &&
      mv "$LAB_STATE/turn/pid" "$LAB_STATE/turn/pid.$$" 2>/dev/null; then
      # Another command may have taken over since the read: the file moved
      # is then its own, and goes back.
      if [ "$(cat "$LAB_STATE/turn/pid.$$")" = "$turn_holder" ]; then
        rm -f "$LAB_STATE/turn/pid.$$"
        break
      fi
      mv "$LAB_STATE/turn/pid.$$" "$LAB_STATE/turn/pid"
    fi
    [ -n "$turn_told" ] || say 'waiting for another lab command to end'
    turn_told=1
    sleep 2
  done
  echo $$ >"$LAB_STATE/turn/pid"
  LAB_TURN=$$
  trap lab_leave EXIT
}

# lab_leave ends this command's turn; a command with its own EXIT trap
# calls it there.
lab_leave() {
  [ "${LAB_TURN:-}" != $$ ] || rm -rf "$LAB_STATE/turn"
}

# lab_tree prints the name git gives the working tree as it is, untracked
# files included and ignored ones not. The name follows from every path,
# mode and content, as a commit would store them, so a commit of the same
# files has the same one. Made in an index of its own, never in git's.
lab_tree() {
  (
    cd "$LAB_ROOT" || exit 1
    tree_index=$(mktemp) || exit 1
    trap 'rm -f "$tree_index"' EXIT
    cp "$(git rev-parse --git-path index)" "$tree_index" &&
      GIT_INDEX_FILE=$tree_index git add --all &&
      GIT_INDEX_FILE=$tree_index git write-tree
  )
}

# lab_archive PATHSPEC...: archives files of the tree this command works on,
# with the modes of a clone. An ignored file is in no tree, so .env.lab and
# the harness's key stay on the workstation.
lab_archive() {
  (cd "$LAB_ROOT" && git -c tar.umask=0022 archive "$LAB_TREE" -- "$@")
}

# lab_passed NAME FOLDER: keeps the records of a passed check or end-to-end
# run as evidence/NAME-TREE-TIME, if the tree is still the one it tested.
# The folder is the receipt: one rename puts it there whole, and
# scripts/release.sh accepts it for a commit with that tree.
#
# It counts for a day, so the records of a tree that no release tag names
# are removed once older; a release's records stay.
lab_passed() {
  if [ "$(lab_tree)" != "$LAB_TREE" ]; then
    say 'the working tree changed during the run, so the run counts for no commit'
    return 0
  fi
  passed_at=$(date +%s)
  mkdir -p "$LAB_STATE/evidence"
  mv "$2" "$LAB_STATE/evidence/$1-$LAB_TREE-$passed_at"
  say "records: .lab/evidence/$1-$LAB_TREE-$passed_at"
  # Without git's answer nothing is known to be unneeded.
  passed_tagged=$(cd "$LAB_ROOT" && git for-each-ref --format='%(tree) %(objectname) %(*tree) %(*objectname)' refs/tags) || return 0
  for passed_kept in "$LAB_STATE"/evidence/*-*-*; do
    passed_of=${passed_kept%-*}
    case ${passed_kept##*-} in
    '' | *[!0-9]*) continue ;;
    esac
    [ $((passed_at - ${passed_kept##*-})) -gt 86400 ] || continue
    case $passed_tagged in
    *"${passed_of##*-}"*) ;;
    *) rm -rf "$passed_kept" ;;
    esac
  done
}

# lab_init takes the turn, names the tree the command works on (LAB_TREE),
# reads .env.lab, and stops unless the API host is the allowed one and
# presents the recorded certificate.
lab_init() {
  [ -f "$LAB_MAIN_TREE/.env.lab" ] || die ".env.lab is missing"
  lab_turn
  LAB_TREE=$(lab_tree) || die 'git cannot read the working tree'
  # shellcheck disable=SC1091
  . "$LAB_MAIN_TREE/.env.lab"
  for name in LAB_API_URL LAB_API_HOST_ALLOWED LAB_API_FINGERPRINT LAB_TOKEN_ID \
    LAB_TOKEN_SECRET LAB_NODE LAB_STORAGE LAB_BRIDGE LAB_VMID_FIRST LAB_VMID_LAST; do
    eval "value=\${$name:-}"
    # shellcheck disable=SC2154
    [ -n "$value" ] || die "$name is not set in .env.lab"
  done

  lab_hostport=${LAB_API_URL#https://}
  lab_hostport=${lab_hostport%%/*}
  [ "${lab_hostport%:*}" = "$LAB_API_HOST_ALLOWED" ] ||
    die "the API host ${lab_hostport%:*} is not the allowed lab host"

  # No token until the fingerprint matches. curl, not `openssl s_client`,
  # which on Windows ends two seconds after the answer.
  lab_cert=$(curl --silent --insecure --max-time 20 --output /dev/null --write-out '%{certs}' \
    "https://$lab_hostport/" | openssl x509 2>/dev/null) ||
    die "cannot read the certificate of $lab_hostport"
  lab_seen=$(printf '%s\n' "$lab_cert" | openssl x509 -noout -fingerprint -sha256 | cut -d= -f2)
  [ "$lab_seen" = "$LAB_API_FINGERPRINT" ] ||
    die "the certificate of $lab_hostport does not match the recorded fingerprint (got $lab_seen)"
  LAB_PIN=$(printf '%s\n' "$lab_cert" | openssl x509 -noout -pubkey |
    openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64)

  mkdir -p "$LAB_STATE"
  if [ ! -f "$LAB_KEY" ]; then
    ssh-keygen -q -t ed25519 -N '' -C "$LAB_TAG" -f "$LAB_KEY"
  fi
}

# api METHOD PATH [curl arguments]: prints the response body; fails on a
# transport error or a status of 400 or more.
api() {
  api_method=$1
  api_path=$2
  shift 2
  api_out=$(curl --silent --show-error --max-time 60 --insecure \
    --pinnedpubkey "sha256//$LAB_PIN" --request "$api_method" \
    --header "Authorization: PVEAPIToken=${LAB_TOKEN_ID}=${LAB_TOKEN_SECRET}" \
    --write-out '\n%{http_code}' "$@" "${LAB_API_URL}/api2/json${api_path}") || return 1
  api_code=${api_out##*
}
  api_body=${api_out%
*}
  printf '%s\n' "$api_body"
  [ "$api_code" -lt 400 ]
}

# json_field NAME: prints that string or number field from stdin: the last
# match on the first line that has one.
json_field() {
  sed -n 's/.*"'"$1"'":"\{0,1\}\([^",}]*\).*/\1/p' | head -n 1
}

# wait_task UPID: waits for a Proxmox task and fails unless it ended OK.
wait_task() {
  task=$(printf '%s' "$1" | sed 's/:/%3A/g; s/@/%40/g')
  # Every waiting loop counts in this one global, so none calls another
  # inside its loop.
  tries=0
  while [ "$tries" -lt 600 ]; do
    status=$(api GET "/nodes/$LAB_NODE/tasks/$task/status") || die "cannot read task $1"
    case $status in
    *'"status":"stopped"'*)
      case $status in
      # Warnings are success: a Debian container warns that systemd may
      # need nesting.
      *'"exitstatus":"OK"'* | *'"exitstatus":"WARNINGS'*) return 0 ;;
      *) die "task failed: $(printf '%s' "$status" | json_field exitstatus)" ;;
      esac
      ;;
    esac
    tries=$((tries + 1))
    sleep 1
  done
  die "task $1 did not finish in ten minutes"
}

in_range() {
  [ "$1" -ge "$LAB_VMID_FIRST" ] && [ "$1" -le "$LAB_VMID_LAST" ]
}

# lab_owned VMID: true only for a container in the range with the harness's
# tag; nothing is stopped, changed or destroyed without it. Status 1: not
# the harness's; 2: configuration unreadable, so unknown. The configuration
# stays in owned_config.
lab_owned() {
  in_range "$1" || return 1
  owned_config=$(api GET "/nodes/$LAB_NODE/lxc/$1/config" 2>/dev/null) || return 2
  # The whole tag, in Proxmox's semicolon-separated list.
  case ";$(printf '%s' "$owned_config" | json_field tags);" in
  *";$LAB_TAG;"*) return 0 ;;
  *) return 1 ;;
  esac
}

# lab_list: prints "VMID role=<role> created=<epoch>" per harness container.
# It fails when any container in the range cannot be read: one left out
# would look missing, and its caller would create a second.
lab_list() {
  list=$(api GET "/nodes/$LAB_NODE/lxc") || die "cannot list containers"
  case $list in
  *'"data":'*) ;;
  *) die "the node's list of containers is not an answer of the API" ;;
  esac
  for list_id in $(printf '%s' "$list" | grep -o '"vmid":"\{0,1\}[0-9]*' | grep -o '[0-9]*$'); do
    in_range "$list_id" || continue
    list_owned=0
    lab_owned "$list_id" || list_owned=$?
    case $list_owned in
    0) printf '%s %s\n' "$list_id" "$(printf '%s' "$owned_config" | json_field description)" ;;
    1)
      # The tag arrives when creation ends, so a container still being
      # created may be one an interrupted command requested.
      case $owned_config in
      *'"lock":"create"'*) die "container $list_id is still being created: run the command again in a minute" ;;
      esac
      ;;
    *) die "cannot read the configuration of container $list_id" ;;
    esac
  done
}

# lab_find ROLE: prints the VMID of the container with that role, or
# nothing; it fails when lab_list does, so its caller creates nothing.
lab_find() {
  find_all=$(lab_list) || return 1
  printf '%s\n' "$find_all" | sed -n "s/^\([0-9]*\) .*role=$1.*/\1/p" | head -n 1
}

# lab_free_vmid: prints the first VMID in the range that no guest uses.
lab_free_vmid() {
  used=$(api GET "/cluster/resources?type=vm") || die "cannot list guests"
  used=$(printf '%s' "$used" | grep -o '"vmid":"\{0,1\}[0-9]*' | grep -o '[0-9]*$')
  id=$LAB_VMID_FIRST
  while [ "$id" -le "$LAB_VMID_LAST" ]; do
    if ! printf '%s\n' "$used" | grep -qx "$id" &&
      ! api GET "/nodes/$LAB_NODE/lxc/$id/config" >/dev/null 2>&1; then
      printf '%s\n' "$id"
      return 0
    fi
    id=$((id + 1))
  done
  die "no free VMID between $LAB_VMID_FIRST and $LAB_VMID_LAST"
}

# lab_mac VMID: prints a locally administered MAC address fixed per VMID, so
# a re-created container gets its predecessor's lease rather than holding a
# new one until the DHCP pool runs out. Needs the lab template, whose DHCP
# client requests its lease by MAC address alone (template-build.sh).
lab_mac() {
  printf '02:56:4B:00:%02X:%02X\n' $(($1 / 256)) $(($1 % 256))
}

# lab_make ROLE TEMPLATE MEMORY_MB DISK_GB CORES: requests an unprivileged
# container with the harness's tag and key, started once created, and
# prints "VMID UPID". The VMID is taken on return, so several can be
# requested in turn and created in parallel.
lab_make() {
  create_id=$(lab_free_vmid)
  create_net="name=eth0,bridge=$LAB_BRIDGE,hwaddr=$(lab_mac "$create_id"),ip=dhcp"
  if [ -n "${LAB_VLAN:-}" ]; then
    create_net="$create_net,tag=$LAB_VLAN"
  fi
  say "creating container $create_id ($1)"
  upid=$(api POST "/nodes/$LAB_NODE/lxc" \
    --data-urlencode "vmid=$create_id" \
    --data-urlencode "ostemplate=$2" \
    --data-urlencode "hostname=$LAB_TAG-$1-$create_id" \
    --data-urlencode "storage=$LAB_STORAGE" \
    --data-urlencode "rootfs=$LAB_STORAGE:$4" \
    --data-urlencode "memory=$3" \
    --data-urlencode "swap=0" \
    --data-urlencode "cores=$5" \
    --data-urlencode "net0=$create_net" \
    --data-urlencode "unprivileged=1" \
    --data-urlencode "onboot=0" \
    --data-urlencode "start=1" \
    --data-urlencode "tags=$LAB_TAG" \
    --data-urlencode "description=role=$1 created=$(date +%s)" \
    --data-urlencode "ssh-public-keys=$(cat "$LAB_KEY.pub")") ||
    die "cannot create a container: $upid"
  # Printed before the wait, so that a caller interrupted during it still
  # destroys the container.
  printf '%s %s\n' "$create_id" "$(printf '%s' "$upid" | json_field data)"
  tries=0
  until api GET "/nodes/$LAB_NODE/lxc/$create_id/config" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || die "container $create_id did not appear"
    sleep 1
  done
}

# lab_made VMID TASK: waits for the creation and stops unless the container
# has its VMID's MAC address (lab_mac); any other takes a new lease.
lab_made() {
  wait_task "$2"
  api GET "/nodes/$LAB_NODE/lxc/$1/config" | grep -qiF "hwaddr=$(lab_mac "$1")" ||
    die "container $1 does not have the MAC address of its VMID"
}

# lab_create ROLE TEMPLATE MEMORY_MB DISK_GB CORES: lab_make, then waits;
# prints the VMID.
lab_create() {
  create_made=$(lab_make "$@") || exit 1
  lab_made "${create_made%% *}" "${create_made#* }"
  printf '%s\n' "${create_made%% *}"
}

# lab_stop VMID: stops a container the caller knows is the harness's. The
# host refuses for one not running, which is fine.
lab_stop() {
  if upid=$(api POST "/nodes/$LAB_NODE/lxc/$1/status/stop" 2>/dev/null); then
    wait_task "$(printf '%s' "$upid" | json_field data)"
  fi
}

# lab_destroy VMID: destroys one of the harness's own containers. The host
# stops it first (force).
lab_destroy() {
  lab_owned "$1" || die "refusing to destroy $1: it is not a harness container, or its configuration cannot be read"
  say "destroying container $1"
  upid=$(api DELETE "/nodes/$LAB_NODE/lxc/$1?purge=1&force=1") || die "cannot destroy $1: $upid"
  wait_task "$(printf '%s' "$upid" | json_field data)"
}

# lab_address VMID: waits for the IPv4 address and prints it, recording it
# in .lab/addresses to report a changed one: a new lease, which lab_mac
# exists to prevent.
lab_address() {
  tries=0
  while [ "$tries" -lt 120 ]; do
    address=$(api GET "/nodes/$LAB_NODE/lxc/$1/interfaces" 2>/dev/null |
      grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | grep -v '^127\.' | head -n 1) || true
    if [ -n "$address" ]; then
      mkdir -p "$LAB_STATE/addresses"
      if [ -f "$LAB_STATE/addresses/$1" ] && [ "$(cat "$LAB_STATE/addresses/$1")" != "$address" ]; then
        say "container $1 has a new address: it did not get the lease of the previous container with this VMID"
      fi
      printf '%s\n' "$address" >"$LAB_STATE/addresses/$1"
      printf '%s\n' "$address"
      return 0
    fi
    tries=$((tries + 1))
    sleep 1
  done
  die "container $1 got no address"
}

# Disposable containers, so their host keys are neither checked nor stored.
lab_ssh() {
  ssh_address=$1
  shift
  ssh -i "$LAB_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    "root@$ssh_address" "$@"
}

# quote ARGUMENTS: quotes them for a remote shell.
quote() {
  for argument in "$@"; do
    printf "'%s' " "$(printf '%s' "$argument" | sed "s/'/'\\\\''/g")"
  done
}

lab_wait_ssh() {
  tries=0
  while [ "$tries" -lt 120 ]; do
    if lab_ssh "$1" true 2>/dev/null; then
      return 0
    fi
    tries=$((tries + 1))
    sleep 1
  done
  die "cannot sign in over SSH at $1"
}
