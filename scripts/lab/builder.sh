#!/bin/sh
# The builder: a container kept between runs, so a check takes seconds, not
# minutes, and how the working tree gets into it. Sourced after lib.sh.
# `reap` removes it once a day old; the next command makes a new one.

# The parallel tests are bound by processor time and gain from every core
# up to about this number.
LAB_BUILDER_CORES=16
LAB_BUILDER_MEMORY=8192

# lab_builder: prints the builder's address, creating it if needed, with the
# working tree in /src and the toolchain installed.
lab_builder() {
  [ -n "${LAB_TEMPLATE_DEBIAN:-}" ] || die "LAB_TEMPLATE_DEBIAN is not set in .env.lab"
  builder_id=$(lab_find builder) || die 'cannot tell whether the lab has a builder, so none is created'
  # One created or started here needs some seconds before SSH answers.
  builder_started=
  if [ -z "$builder_id" ]; then
    builder_id=$(lab_create builder "$LAB_TEMPLATE_DEBIAN" "$LAB_BUILDER_MEMORY" 8 "$LAB_BUILDER_CORES")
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

# lab_pack PATHSPEC...: archives tracked and untracked files, never ignored
# ones, so .env.lab and the harness's key stay on the workstation.
lab_pack() {
  (cd "$LAB_ROOT" && git ls-files -co --exclude-standard -z -- "$@" |
    tar --null --no-recursion --ignore-failed-read --owner=0 --group=0 -T - -cf - 2>/dev/null)
}

# lab_vendor: prints a hash of git's index of vendor/, or nothing when vendor/
# has a changed or untracked file, since the hash would not name it.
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

# lab_push ADDRESS: replaces the builder's /src with the working tree and
# runs builder-setup.sh in the same session.
#
# vendor/ is 97% of the tree and changes only with `go mod vendor`, so the
# builder keeps a copy outside /src named by lab_vendor, and a tree with
# that name is sent without vendor/. Everything is sent when there is no
# name or no copy under it; the copy is taken from a tree sent in full.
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
    # 200 means no copy under the name; no setup command exits with 200.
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
  # Named only if vendor/ still has the name after sending: a file changed
  # during packing would be in the copy but not the name.
  if [ -n "$push_name" ] && [ "$(lab_vendor)" = "$push_name" ]; then
    lab_ssh "$1" "mv $push_kept/$push_name.new $push_kept/$push_name" >&2 || return 1
  fi
}
