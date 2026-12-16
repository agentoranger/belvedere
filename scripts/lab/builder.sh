#!/bin/sh
# The builder: the only container the harness keeps between runs, so that a
# check takes seconds and not minutes. Sourced after lib.sh. `reap` removes it
# once it is a day old, and the next check creates a new one.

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
    builder_id=$(lab_create builder "$LAB_TEMPLATE_DEBIAN" 4096 8 4)
  else
    # Start the builder in case the host stopped it when the host restarted.
    api POST "/nodes/$LAB_NODE/lxc/$builder_id/status/start" >/dev/null 2>&1 || true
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
