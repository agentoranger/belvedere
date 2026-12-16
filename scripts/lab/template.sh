#!/bin/sh
# The lab's Alpine template. Sourced after lib.sh and builder.sh.
#
# Proxmox's Alpine template has no SSH server, and the API cannot run a
# command in a container, so the harness could do nothing in one. The lab
# template is the official one plus an SSH server, with a DHCP client that
# asks for its lease by the card's address alone: it is made in the builder
# from the file Proxmox publishes, and uploaded to the lab host's template
# storage under a name that carries the harness's tag. It is made once and
# found again by its name.

# What template-build.sh makes is counted, since a template made before a
# change there is not the one to use, and is found by its name all the same.
# 2: the DHCP client's identifier.
LAB_TEMPLATE_MADE=2

# lab_alpine_template BUILDER_ADDRESS: prints the volume id of the lab
# template, making and uploading it when the storage does not hold it yet.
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

  say "making the lab template $template_name"
  lab_ssh "$1" "sh /src/scripts/lab/template-build.sh $(quote "$template_official" "$template_name")" >&2
  lab_ssh "$1" "cat /tmp/$template_name" >"$LAB_STATE/$template_name"
  upid=$(api POST "/nodes/$LAB_NODE/storage/$template_storage/upload" \
    --max-time 600 --form content=vztmpl --form "filename=@$LAB_STATE/$template_name") ||
    die "cannot upload the lab template: $upid"
  wait_task "$(printf '%s' "$upid" | json_field data)"
  rm -f "$LAB_STATE/$template_name"

  # The harness keeps one file on the storage: those it made before go, each
  # by its whole name. The first had no count in its name.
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
