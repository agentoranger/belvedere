#!/bin/sh
# Shared functions of the lab harness. Sourced, never run.
#
# The harness talks to one Proxmox host through its API, and works inside the
# containers it creates over SSH, because the API cannot run a command in a
# container. Its safety limits are in this file: the host allow-list and the
# pinned certificate (lab_init), and the VMID range and the tag (lab_owned),
# which every function that changes or destroys a container checks.

LAB_TAG=visitor-kiosk-lab
LAB_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
# The lab's settings and state belong to the clone. A second working tree of
# the clone (git worktree) uses the .env.lab and .lab of the first, so that a
# command run there tests that tree with the same lab.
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

# lab_turn waits until no other harness command runs, in any working tree of
# the clone. The commands share the builder: each puts its own tree in /src
# and builds there. Two at the same time would replace each other's tree and
# leave the tests too little processor time to pass. The lock is a folder
# that holds the process ID of its command. The next command takes over the
# folder of a command that was killed.
lab_turn() {
  [ -z "${LAB_TURN:-}" ] || return 0
  mkdir -p "$LAB_STATE"
  turn_told=
  until mkdir "$LAB_STATE/turn" 2>/dev/null; do
    turn_holder=$(cat "$LAB_STATE/turn/pid" 2>/dev/null) || turn_holder=
    # Moving the file away decides which of several waiting commands gets
    # the turn of a command that is gone.
    if [ -n "$turn_holder" ] && ! kill -0 "$turn_holder" 2>/dev/null &&
      mv "$LAB_STATE/turn/pid" "$LAB_STATE/turn/pid.$$" 2>/dev/null; then
      rm -f "$LAB_STATE/turn/pid.$$"
      break
    fi
    [ -n "$turn_told" ] || say 'waiting for another lab command to end'
    turn_told=1
    sleep 2
  done
  echo $$ >"$LAB_STATE/turn/pid"
  LAB_TURN=$$
  export LAB_TURN
  trap lab_leave EXIT
}

# lab_leave ends the turn of this command. A command that sets its own trap
# for its exit calls it there.
lab_leave() {
  [ "${LAB_TURN:-}" != $$ ] || rm -rf "$LAB_STATE/turn"
}

# lab_commit prints the commit of the working tree, if the tree is exactly
# that commit: no file changed, and none that git does not know.
lab_commit() {
  (cd "$LAB_ROOT" && [ -z "$(git status --porcelain)" ] && git rev-parse HEAD) || true
}

# lab_passed NAME COMMIT: records that a commit passed the check or the
# end-to-end run, if the tree was that commit when the run began and still
# is. scripts/release.sh reads the record, and does not repeat a run that
# passed on the commit it releases.
lab_passed() {
  [ -n "$2" ] && [ "$(lab_commit)" = "$2" ] || return 0
  printf '%s %s\n' "$2" "$(date +%s)" >"$LAB_STATE/passed-$1"
}

# lab_init takes this command's turn, reads .env.lab and stops unless the API
# host is the one the file allows and presents the certificate the file
# records.
lab_init() {
  [ -f "$LAB_MAIN_TREE/.env.lab" ] || die ".env.lab is missing"
  lab_turn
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

  # curl prints the certificates the host presents, its own first. The
  # request carries no token: the host is not trusted until the fingerprint
  # below matches. (`openssl s_client` prints the certificate too, but on
  # Windows it ends only two seconds after the answer.)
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

# api METHOD PATH [curl arguments]: one API call. Prints the response body and
# fails on a transport error or an HTTP status of 400 or more.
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

# json_field NAME: prints the string or number value with that name from
# stdin. It takes the first line that has one, and the last match on that
# line.
json_field() {
  sed -n 's/.*"'"$1"'":"\{0,1\}\([^",}]*\).*/\1/p' | head -n 1
}

# wait_task UPID: waits for a Proxmox task and fails unless it ended OK.
wait_task() {
  task=$(printf '%s' "$1" | sed 's/:/%3A/g; s/@/%40/g')
  tries=0
  while [ "$tries" -lt 300 ]; do
    status=$(api GET "/nodes/$LAB_NODE/tasks/$task/status") || die "cannot read task $1"
    case $status in
    *'"status":"stopped"'*)
      case $status in
      # A task that ended with warnings succeeded: for example, creating a
      # Debian container warns that systemd may need nesting.
      *'"exitstatus":"OK"'* | *'"exitstatus":"WARNINGS'*) return 0 ;;
      *) die "task failed: $(printf '%s' "$status" | json_field exitstatus)" ;;
      esac
      ;;
    esac
    tries=$((tries + 1))
    sleep 2
  done
  die "task $1 did not finish in ten minutes"
}

in_range() {
  [ "$1" -ge "$LAB_VMID_FIRST" ] && [ "$1" -le "$LAB_VMID_LAST" ]
}

# lab_owned VMID: true only for a container inside the range that has the
# harness's tag. Nothing is stopped, changed or destroyed without this check.
# The status is 1 for a container that is not the harness's, and 2 for one
# whose configuration cannot be read, about which nothing is known. The
# configuration it read stays in owned_config.
lab_owned() {
  in_range "$1" || return 1
  owned_config=$(api GET "/nodes/$LAB_NODE/lxc/$1/config" 2>/dev/null) || return 2
  # Match the whole tag in the tag list, which Proxmox separates with
  # semicolons.
  case ";$(printf '%s' "$owned_config" | json_field tags);" in
  *";$LAB_TAG;"*) return 0 ;;
  *) return 1 ;;
  esac
}

# lab_list: prints each of the harness's containers on a line: its VMID, then
# the description the harness gave it, "role=<role> created=<seconds since
# 1970>". It fails when the node's list or a container in the range cannot
# be read. A container left out for that reason would be taken for one that
# does not exist, and the command that looked for it would create a second.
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
      # A container gets its tag when its creation ends. One that is still
      # being created may therefore be the harness's, requested by a command
      # that was interrupted.
      case $owned_config in
      *'"lock":"create"'*) die "container $list_id is still being created: run the command again in a minute" ;;
      esac
      ;;
    *) die "cannot read the configuration of container $list_id" ;;
    esac
  done
}

# lab_find ROLE: prints the VMID of the harness's container with that role,
# or nothing when it has none. It fails when lab_list does: its caller then
# stops, and creates nothing.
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

# lab_mac VMID: prints the MAC address of a container's network card, always
# the same for a VMID. A container re-created under a VMID then gets the
# lease of the previous one. Otherwise every new container would hold its
# own lease until it expired, and the DHCP pool would run out. This also
# needs the lab template, whose DHCP client requests its lease by the MAC
# address alone (template-build.sh). The first byte marks the address as
# locally administered.
lab_mac() {
  printf '02:56:4B:00:%02X:%02X\n' $(($1 / 256)) $(($1 % 256))
}

# lab_make ROLE TEMPLATE MEMORY_MB DISK_GB CORES: requests an unprivileged
# container with the harness's tag and key, which starts once it is created.
# Prints its VMID and the ID of the task that creates it, for wait_task. The
# VMID is taken by the time this returns, so the next call finds another:
# several containers can be requested one after another and created in
# parallel.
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
  # The line is printed as soon as the container is requested, before the
  # wait below: the caller destroys what the line names when it ends, also
  # when an interrupt ends it during the wait.
  printf '%s %s\n' "$create_id" "$(printf '%s' "$upid" | json_field data)"
  tries=0
  until api GET "/nodes/$LAB_NODE/lxc/$create_id/config" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || die "container $create_id did not appear"
    sleep 1
  done
}

# lab_made VMID TASK: waits until the container is created, and checks that it
# has the MAC address of its VMID (lab_mac). With any other MAC address it
# takes a new lease, so the run stops before it takes more.
lab_made() {
  wait_task "$2"
  api GET "/nodes/$LAB_NODE/lxc/$1/config" | grep -qiF "hwaddr=$(lab_mac "$1")" ||
    die "container $1 does not have the MAC address of its VMID"
}

# lab_create ROLE TEMPLATE MEMORY_MB DISK_GB CORES: calls lab_make and waits
# until the container is created. Prints its VMID.
lab_create() {
  create_made=$(lab_make "$@") || exit 1
  lab_made "${create_made%% *}" "${create_made#* }"
  printf '%s\n' "${create_made%% *}"
}

# lab_stop VMID: stops a container that its caller knows to be the harness's,
# and waits until it has stopped. The host refuses the request for a
# container that is not running, which stays as it is.
lab_stop() {
  if upid=$(api POST "/nodes/$LAB_NODE/lxc/$1/status/stop" 2>/dev/null); then
    wait_task "$(printf '%s' "$upid" | json_field data)"
  fi
}

# lab_destroy VMID: stops and destroys one of the harness's own containers.
lab_destroy() {
  lab_owned "$1" || die "refusing to destroy $1: it is not a harness container, or its configuration cannot be read"
  say "destroying container $1"
  lab_stop "$1"
  upid=$(api DELETE "/nodes/$LAB_NODE/lxc/$1?purge=1&force=1") || die "cannot destroy $1: $upid"
  wait_task "$(printf '%s' "$upid" | json_field data)"
}

# lab_address VMID: waits for the container's IPv4 address and prints it.
# The address is stored in .lab/addresses. A VMID that comes back with a
# different address is reported: it got a new lease, which lab_mac exists to
# prevent.
lab_address() {
  tries=0
  while [ "$tries" -lt 60 ]; do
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
    sleep 2
  done
  die "container $1 got no address"
}

# The containers are disposable, and so are their host keys, so the keys are
# neither checked nor stored.
lab_ssh() {
  ssh_address=$1
  shift
  ssh -i "$LAB_KEY" -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=ERROR \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    "root@$ssh_address" "$@"
}

# lab_wait_ssh ADDRESS: waits until the container accepts an SSH sign-in.
lab_wait_ssh() {
  tries=0
  while [ "$tries" -lt 60 ]; do
    if lab_ssh "$1" true 2>/dev/null; then
      return 0
    fi
    tries=$((tries + 1))
    sleep 2
  done
  die "cannot sign in over SSH at $1"
}

# lab_pack PATHSPEC...: writes an archive of the working tree as git sees it:
# tracked files and untracked ones, never ignored ones, so that .env.lab and
# the harness's key stay on the workstation.
lab_pack() {
  (cd "$LAB_ROOT" && git ls-files -co --exclude-standard -z -- "$@" |
    tar --null --no-recursion --ignore-failed-read --owner=0 --group=0 -T - -cf - 2>/dev/null)
}

# lab_vendor: prints a name for the content of vendor/ in the working tree,
# or nothing when git cannot vouch for that content. The name is the hash of
# git's list of the folder's files and their content. It names the folder
# itself only while git reports no changed file and no unknown file in it.
lab_vendor() {
  (
    cd "$LAB_ROOT" || exit 1
    vendor_changed=$(git status --porcelain --untracked-files=all -- vendor) || exit 1
    [ -z "$vendor_changed" ] || exit 1
    vendor_listed=$(git ls-files -s -- vendor) || exit 1
    [ -n "$vendor_listed" ] || exit 1
    printf '%s\n' "$vendor_listed" | git hash-object --stdin
  ) 2>/dev/null || true
}

# lab_push ADDRESS: replaces /src in the builder with the working tree
# (lab_pack), and runs builder-setup.sh there in the same session.
#
# vendor/ is 97% of the tree and changes only with `go mod vendor`. So the
# builder keeps one copy of it outside /src, in a folder named after its
# content (lab_vendor), and a tree whose vendor/ has that name is sent
# without it: the builder puts its copy in. Everything is sent when the
# folder has no name, and when the builder has no copy under the name. The
# copy is independent of /src, so a command that replaces /src in another
# way leaves it whole, and it is taken from a tree that was sent in full.
lab_push() {
  push_kept=/var/cache/lab-vendor
  push_setup='cd /src && sh scripts/lab/builder-setup.sh'
  push_name=$(lab_vendor)
  # The name becomes part of a command, so only a hash is accepted.
  case $push_name in
  *[!0-9a-f]*) push_name= ;;
  esac
  if [ -n "$push_name" ]; then
    push_status=0
    # 200 is the builder's answer that it has no copy under the name. It has
    # read nothing by then, and no command of the setup ends with 200.
    lab_pack . ':(exclude)vendor' | lab_ssh "$1" "[ -d $push_kept/$push_name ] || exit 200
      rm -rf /src && mkdir /src && tar --no-same-owner -xf - -C /src &&
      cp -a $push_kept/$push_name /src/vendor && $push_setup" >&2 || push_status=$?
    case $push_status in
    0) return 0 ;;
    200) ;;
    *) return "$push_status" ;;
    esac
  fi
  push_keep=
  if [ -n "$push_name" ]; then
    push_keep="rm -rf $push_kept && mkdir -p $push_kept && cp -a /src/vendor $push_kept/$push_name.new &&"
  fi
  lab_pack . | lab_ssh "$1" "rm -rf /src && mkdir /src && tar --no-same-owner -xf - -C /src &&
    $push_keep $push_setup" >&2 || return 1
  # The copy gets its name only if vendor/ still has it after it was sent: a
  # file that changed while the tree was packed is in the copy, and not in
  # the name.
  if [ -n "$push_name" ] && [ "$(lab_vendor)" = "$push_name" ]; then
    lab_ssh "$1" "mv $push_kept/$push_name.new $push_kept/$push_name" >&2 || return 1
  fi
}
