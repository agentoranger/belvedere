#!/bin/sh
# The lab's Alpine template. Sourced after lib.sh and builder.sh.
#
# The official template plus an SSH server, which the harness needs, and a
# DHCP client that leases by MAC address alone. Built once in the builder
# and uploaded to the host's template storage under a name with the
# harness's tag, by which it is found again.

# template-build.sh's version, part of the name, so that a template built
# before a change to that script is not used.
LAB_TEMPLATE_MADE=2

# lab_alpine_template BUILDER_ADDRESS: prints the lab template's volume id,
# building and uploading it first if needed.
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

  # Keep one: remove every other template named with the harness's tag,
  # which nothing else on the storage uses.
  printf '%s' "$template_have" | grep -o '"volid":"[^"]*"' | cut -d'"' -f4 | while read -r template_old; do
    case $template_old in
    "$template_volume") ;;
    "$template_storage:vztmpl/$LAB_TAG-"*)
      say "removing the lab template ${template_old##*/}"
      api DELETE "/nodes/$LAB_NODE/storage/$template_storage/content/$template_old" >/dev/null ||
        say "cannot remove ${template_old##*/}: it stays on $template_storage"
      ;;
    esac
  done
  printf '%s\n' "$template_volume"
}
