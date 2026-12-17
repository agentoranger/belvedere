#!/bin/sh
# The lab's Alpine template. Sourced after lib.sh and builder.sh.
#
# Proxmox's Alpine template has no SSH server, and the API cannot run a
# command in a container, so the harness could not do anything inside one.
# The lab template is the official one plus an SSH server, with a DHCP
# client that requests its lease by the network card's MAC address only. It
# is built in the builder from the file Proxmox publishes, and uploaded to
# the lab host's template storage under a name that includes the harness's
# tag. It is built once and found again by its name.

# The version of what template-build.sh produces. It is part of the
# template's name, because a template built before a change to that script
# must not be used, yet would still be found by an unversioned name.
# 2: the DHCP client's identifier.
LAB_TEMPLATE_MADE=2

# lab_alpine_template BUILDER_ADDRESS: prints the volume id of the lab
# template, building and uploading it if the storage does not have it yet.
lab_alpine_template() {
  [ -n "${LAB_TEMPLATE_ALPINE:-}" ] || die "LAB_TEMPLATE_ALPINE is not set in .env.lab"
  template_storage=${LAB_TEMPLATE_ALPINE%%:*}
  template_official=${LAB_TEMPLATE_ALPINE##*/}
  template_name=$LAB_TAG-$LAB_TEMPLATE_MADE-$template_official
  template_volume=$template_storage:vztmpl/$template_name

  template_have=$(api GET "/nodes/$LAB_NODE/storage/$template_storage/content?content=vztmpl") ||
    die "cannot list the templates of $template_storage"
  case $template_have in
  *"\"$template_volume\""*)
    printf '%s\n' "$template_volume"
    return 0
    ;;
  esac

  say "building the lab template $template_name"
  lab_ssh "$1" "sh /src/scripts/lab/template-build.sh $(quote "$template_official" "$template_name")" >&2
  lab_ssh "$1" "cat /tmp/$template_name" >"$LAB_STATE/$template_name"
  upid=$(api POST "/nodes/$LAB_NODE/storage/$template_storage/upload" \
    --max-time 600 --form content=vztmpl --form "filename=@$LAB_STATE/$template_name") ||
    die "cannot upload the lab template: $upid"
  wait_task "$(printf '%s' "$upid" | json_field data)"
  rm -f "$LAB_STATE/$template_name"

  # The harness keeps one template file on the storage: it removes the ones
  # it built before, each by its full name. The first version had no number
  # in its name.
  template_count=1
  while [ "$template_count" -lt "$LAB_TEMPLATE_MADE" ]; do
    template_old=$template_storage:vztmpl/$LAB_TAG-$template_count-$template_official
    [ "$template_count" -gt 1 ] || template_old=$template_storage:vztmpl/$LAB_TAG-$template_official
    case $template_have in
    *"\"$template_old\""*)
      say "removing the lab template ${template_old##*/}"
      api DELETE "/nodes/$LAB_NODE/storage/$template_storage/content/$template_old" >/dev/null ||
        say "cannot remove ${template_old##*/}: it stays on $template_storage"
      ;;
    esac
    template_count=$((template_count + 1))
  done
  printf '%s\n' "$template_volume"
}
