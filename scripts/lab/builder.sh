#!/bin/sh
# The builder: a container the harness keeps between runs, so that a check
# takes seconds and not minutes. Sourced after lib.sh. `reap` removes it once
# it is a day old, and the next command that needs it creates a new one.

# The builder's size. The tests run in parallel and are limited by processor
# time, so the test step gets shorter with every core up to about this
# number.
LAB_BUILDER_CORES=8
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

# quote ARGUMENTS: prints the arguments as one string that a remote shell
# parses back into the same arguments.
quote() {
  for argument in "$@"; do
    printf "'%s' " "$(printf '%s' "$argument" | sed "s/'/'\\\\''/g")"
  done
}
