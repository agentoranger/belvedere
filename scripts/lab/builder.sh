#!/bin/sh
# The builder: a container kept between runs, so a check takes seconds, not
# minutes, and how the working tree gets into it. Sourced after lib.sh.
# `reap` removes it once a day old; the next command makes a new one.

# shellcheck source=scripts/lab/template.sh
. "$(dirname "$0")/template.sh"

# The parallel tests are bound by processor time and gain from every core
# up to about this number.
LAB_BUILDER_CORES=16
LAB_BUILDER_MEMORY=8192

# lab_builder: prints the builder's address, creating it if needed, with
# LAB_TREE in /src and the toolchain installed.
lab_builder() {
  builder_id=$(lab_find builder) || die 'cannot tell whether the lab has a builder, so none is created'
  # One created or started here needs some seconds before SSH answers.
  builder_started=
  if [ -z "$builder_id" ]; then
    builder_template=$(lab_template debian) || exit 1
    builder_id=$(lab_create builder "$builder_template" "$LAB_BUILDER_MEMORY" 8 "$LAB_BUILDER_CORES")
    builder_started=1
  else
    # Resize to this size; new cores show only after a restart.
    builder_config=$(api GET "/nodes/$LAB_NODE/lxc/$builder_id/config") || die "cannot read the builder's configuration"
    case $(printf '%s' "$builder_config" | json_field cores)/$(printf '%s' "$builder_config" | json_field memory) in
    "$LAB_BUILDER_CORES/$LAB_BUILDER_MEMORY") ;;
    *)
      say "resizing the builder to $LAB_BUILDER_CORES cores and $LAB_BUILDER_MEMORY MB"
      api PUT "/nodes/$LAB_NODE/lxc/$builder_id/config" --data-urlencode "cores=$LAB_BUILDER_CORES" \
        --data-urlencode "memory=$LAB_BUILDER_MEMORY" >/dev/null || die "cannot resize the builder"
      lab_stop "$builder_id"
      ;;
    esac
    # Stopped above or by a host restart; the host refuses if it runs.
    if upid=$(api POST "/nodes/$LAB_NODE/lxc/$builder_id/status/start" 2>/dev/null); then
      wait_task "$(printf '%s' "$upid" | json_field data)"
      builder_started=1
    fi
  fi
  builder_address=$(lab_address "$builder_id")
  [ -z "$builder_started" ] || lab_wait_ssh "$builder_address"
  lab_push "$builder_address" || exit 1
  printf '%s\n' "$builder_address"
}

# lab_push ADDRESS: replaces the builder's /src with the tree, sent as git
# stores it, and runs builder-setup.sh in the same session.
#
# vendor/ is 97% of the tree and changes only with `go mod vendor`, so the
# builder keeps a copy outside /src under git's name for its content, and a
# tree with that vendor/ is sent without it. The copy is taken from a tree
# sent in full, and has the name only once it is whole.
#
# The files get the builder's time (-m), because scripts/lab/go compares
# theirs with it.
lab_push() {
  push_kept=/var/cache/lab-vendor
  push_unpack='rm -rf /src && mkdir /src && tar --no-same-owner -m -xf - -C /src'
  push_setup='cd /src && sh scripts/lab/builder-setup.sh'
  push_name=$(cd "$LAB_ROOT" && git rev-parse --verify --quiet "$LAB_TREE:vendor") || push_name=none
  push_status=0
  # 200 means no copy under the name; no setup command exits with 200.
  lab_archive . ':(exclude)vendor' | lab_ssh "$1" "[ -d $push_kept/$push_name ] || exit 200
    $push_unpack && cp -a $push_kept/$push_name /src/vendor && $push_setup" >&2 || push_status=$?
  [ "$push_status" = 200 ] || return "$push_status"
  lab_archive . | lab_ssh "$1" "$push_unpack && rm -rf $push_kept && mkdir -p $push_kept &&
    { [ ! -d /src/vendor ] || { cp -a /src/vendor $push_kept/new && mv $push_kept/new $push_kept/$push_name; }; } &&
    $push_setup" >&2
}
