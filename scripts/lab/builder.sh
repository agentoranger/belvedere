#!/bin/sh
# The builder: the only container the harness keeps between runs, so that a
# check takes seconds and not minutes. Sourced after lib.sh. `reap` removes it
# once it is a day old, and the next check creates a new one.

# The builder's size. The tests are limited by processor time, and the
# packages with the most tests run their tests in parallel, so the test step
# gets shorter with every core up to about this number.
LAB_BUILDER_CORES=8
LAB_BUILDER_MEMORY=8192

# lab_builder: prints the address of the builder, creating it if it does not
# exist, with the working tree in /src and the toolchain installed.
lab_builder() {
  [ -n "${LAB_TEMPLATE_DEBIAN:-}" ] || die "LAB_TEMPLATE_DEBIAN is not set in .env.lab"
  builder_id=
  for id in $(lab_list); do
    case $(lab_note "$id") in
    *role=builder*)
      builder_id=$id
      break
      ;;
    esac
  done
  if [ -z "$builder_id" ]; then
    builder_id=$(lab_create builder "$LAB_TEMPLATE_DEBIAN" "$LAB_BUILDER_MEMORY" 8 "$LAB_BUILDER_CORES")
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
      if upid=$(api POST "/nodes/$LAB_NODE/lxc/$builder_id/status/stop" 2>/dev/null); then
        wait_task "$(printf '%s' "$upid" | json_field data)"
      fi
      ;;
    esac
    # Start the builder: it was stopped above, or the host stopped it when
    # the host restarted.
    if upid=$(api POST "/nodes/$LAB_NODE/lxc/$builder_id/status/start" 2>/dev/null); then
      wait_task "$(printf '%s' "$upid" | json_field data)"
    fi
  fi
  builder_address=$(lab_address "$builder_id")
  lab_wait_ssh "$builder_address"
  lab_push "$builder_address"
  lab_ssh "$builder_address" 'cd /src && sh scripts/lab/builder-setup.sh' >&2
  printf '%s\n' "$builder_address"
}

# quote ARGUMENTS: prints the arguments as one string that a remote shell
# parses back into the same arguments.
quote() {
  for argument in "$@"; do
    printf "'%s' " "$(printf '%s' "$argument" | sed "s/'/'\\\\''/g")"
  done
}
