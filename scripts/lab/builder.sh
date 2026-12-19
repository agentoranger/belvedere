#!/bin/sh
# The builder: a container the harness keeps between runs, so that a check
# takes seconds and not minutes, and the way the working tree gets into it.
# Sourced after lib.sh. `reap` removes the builder once it is a day old, and
# the next command that needs it creates a new one.

# The builder's size. The tests run in parallel and are limited by processor
# time, so the test step gets shorter with every core up to about this
# number.
LAB_BUILDER_CORES=16
LAB_BUILDER_MEMORY=8192

# lab_builder: prints the address of the builder, creating it if it does not
# exist, with the working tree in /src and the toolchain installed.
lab_builder() {
  [ -n "${LAB_TEMPLATE_DEBIAN:-}" ] || die "LAB_TEMPLATE_DEBIAN is not set in .env.lab"
  builder_id=$(lab_find builder) || die 'cannot tell whether the lab has a builder, so none is created'
  # A builder that was running accepts a sign-in. One that was created or
  # started here needs some seconds until it does.
  builder_started=
  if [ -z "$builder_id" ]; then
    builder_id=$(lab_create builder "$LAB_TEMPLATE_DEBIAN" "$LAB_BUILDER_MEMORY" 8 "$LAB_BUILDER_CORES")
    builder_started=1
  else
    # A builder that was created with another size gets this one. A
    # container sees a new number of cores only after a restart.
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
    # Start the builder: it was stopped above, or the host stopped it when
    # the host restarted. The host refuses the request for a builder that
    # is running.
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
