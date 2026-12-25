#!/bin/sh
# The lab's two container templates. Sourced after lib.sh.
#
# Each is made from the newest official one the lab host offers, checked
# against the SHA-512 in the host's index, and kept on the host's template
# storage (LAB_TEMPLATE_STORAGE, `local` unless .env.lab names another) under
# a name with the harness's tag, which no other template has: by it, it is
# found again, and `reap --all` removes it.

# The version of what is done to them here and in template-build.sh, part of
# the name, so that one made before a change is not used.
LAB_TEMPLATE_MADE=3

# lab_templates: prints the volume ids of the harness's templates.
lab_templates() {
  templates_all=$(api GET "/nodes/$LAB_NODE/storage/${LAB_TEMPLATE_STORAGE:-local}/content?content=vztmpl") ||
    die "cannot list the templates of ${LAB_TEMPLATE_STORAGE:-local}"
  printf '%s' "$templates_all" | grep -o "\"volid\":\"[^\"/]*/$LAB_TAG-[^\"]*\"" | cut -d'"' -f4 || true
}

# lab_template_remove VOLUME_ID: removes one that lab_templates printed.
lab_template_remove() {
  say "removing the lab template ${1##*/}"
  upid=$(api DELETE "/nodes/$LAB_NODE/storage/${LAB_TEMPLATE_STORAGE:-local}/content/$1") ||
    die "cannot remove ${1##*/}: $upid"
  wait_task "$(printf '%s' "$upid" | json_field data)"
}

# lab_template SYSTEM [BUILDER_ADDRESS]: prints the volume id of the lab's
# template of SYSTEM, making it first if the storage has none from the newest
# official one, and then removing the older. `alpine` is built in the builder
# (template-build.sh); `debian`, of which the builder itself is made, is the
# official file, which the host downloads.
lab_template() {
  template_storage=${LAB_TEMPLATE_STORAGE:-local}
  template_offered=$(api GET "/nodes/$LAB_NODE/aplinfo") || die "cannot read the host's index of templates"
  # One line for each official template, its name first.
  template_newest=$(printf '%s' "$template_offered" | tr '{' '\n' |
    sed -n 's/.*"template":"\('"$1"'-[0-9.]*-[a-z]*_[^"]*_amd64\.[^"]*\)".*/\1 &/p' | sort -V | tail -n 1)
  [ -n "$template_newest" ] || die "the host's index of templates lists no official one of $1"
  template_name=$LAB_TAG-$LAB_TEMPLATE_MADE-${template_newest%% *}
  template_url=$(printf '%s' "$template_newest" | json_field location)
  template_sum=$(printf '%s' "$template_newest" | json_field sha512sum)
  [ -n "$template_sum" ] || die "the host's index of templates has no checksum of ${template_newest%% *}"
  template_volume=$template_storage:vztmpl/$template_name

  template_have=$(lab_templates) || exit 1
  if ! printf '%s\n' "$template_have" | grep -qxF "$template_volume"; then
    say "making the lab template $template_name"
    if [ "$1" = debian ]; then
      upid=$(api POST "/nodes/$LAB_NODE/storage/$template_storage/download-url" \
        --data-urlencode content=vztmpl --data-urlencode "filename=$template_name" \
        --data-urlencode "url=$template_url" \
        --data-urlencode checksum-algorithm=sha512 --data-urlencode "checksum=$template_sum") ||
        die "the host cannot download $template_url: $upid"
    else
      lab_ssh "$2" "sh /src/scripts/lab/template-build.sh $(quote "$template_url" "$template_sum")" >"$LAB_STATE/$template_name" ||
        die "cannot build $template_name"
      upid=$(api POST "/nodes/$LAB_NODE/storage/$template_storage/upload" \
        --max-time 600 --form content=vztmpl --form "filename=@$LAB_STATE/$template_name") ||
        die "cannot upload the lab template: $upid"
      rm "$LAB_STATE/$template_name"
    fi
    wait_task "$(printf '%s' "$upid" | json_field data)"
    for template_old in $template_have; do
      case $template_old in
      *"-$1-"*) lab_template_remove "$template_old" ;;
      esac
    done
  fi
  printf '%s\n' "$template_volume"
}
