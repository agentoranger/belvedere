#!/bin/sh
# The only way to make a release:
#
#   scripts/release.sh vMAJOR.MINOR.PATCH
#
# On a clean tree identical to origin/main, whose branch and release tags
# GitHub protects, it runs the check and the end-to-end run in the lab
# (unless each passed on this commit within a day), lists the advisories known
# for the release's parts, and only then pushes the annotated tag, which every
# kiosk builds on its next update run. Last it creates the GitHub release page
# from the release's changelog section, that list, and the file of its parts.
#
#   scripts/release.sh page vMAJOR.MINOR.PATCH
#
# creates or completes only the page of a tag already on GitHub.
set -eu
cd "$(dirname "$0")/.."

die() {
  printf 'release: %s\n' "$*" >&2
  exit 1
}

# newest: the highest release tag among those on stdin.
newest() {
  grep -E '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$' |
    sort -t. -k1.2,1n -k2,2n -k3,3n | tail -n 1
}

# repository: sets $api, the address of origin's repository in GitHub's API.
# The URL as it is written, not as git's settings would rewrite it.
repository() {
  api=$(git config --get remote.origin.url) || api=
  case $api in
  https://github.com/*/*) ;;
  *) die 'origin is not a repository on GitHub, over HTTPS' ;;
  esac
  api=${api#https://github.com/}
  api=https://api.github.com/repos/${api%.git}
}

# published PATH: reads what GitHub's API tells anyone under $api, without
# signing in, on one line and without spaces.
published() {
  answer=$(curl --fail --silent --show-error --max-time 30 \
    --header 'Accept: application/vnd.github+json' "$api/$1") ||
    die "cannot read GitHub's protection of the repository ($1), so nothing is released"
  printf '%s' "$answer" | tr -d ' \r\n'
}

# protected: stops unless GitHub refuses to overwrite or delete main, and to
# move or delete a release tag. Every kiosk builds what the newest tag
# names, so whoever could move one would decide what kiosks run.
protected() {
  rules=$(published rules/branches/main)
  for rule in deletion non_fast_forward; do
    case $rules in
    *"\"type\":\"$rule\""*) ;;
    *) die "main has no active \"$rule\" rule on GitHub, so nothing is released" ;;
    esac
  done
  rules=$(published rulesets)
  for id in $(printf '%s' "$rules" | tr '{' '\n' | sed -n 's/^"id":\([0-9][0-9]*\),.*/\1/p'); do
    rules=$(published "rulesets/$id")
    case $rules in *'"target":"tag"'*) ;; *) continue ;; esac
    case $rules in *'"enforcement":"active"'*) ;; *) continue ;; esac
    case $rules in *'"exclude":[]'*) ;; *) continue ;; esac
    case $rules in *'"refs/tags/v*"'* | *'"~ALL"'*) ;; *) continue ;; esac
    case $rules in *'"type":"deletion"'*) ;; *) continue ;; esac
    case $rules in *'"type":"update"'*) return ;; esac
  done
  die 'no active ruleset on GitHub keeps v* tags from being moved and deleted, so nothing is released'
}

# receipt RUN: whether a run passed on $head (lab_passed in
# scripts/lab/lib.sh) less than a day ago. After a day the lab's packages and
# Go patch release may have changed. A receipt that is damaged, from a time
# ahead of the clock, or without its records counts for nothing, and the run
# is made again.
receipt() {
  read -r commit at 2>/dev/null <".lab/passed-$1" || return 1
  [ "$commit" = "$head" ] || return 1
  case $at in
  '' | 0* | *[!0-9]*) return 1 ;;
  esac
  age=$(($(date +%s) - at))
  [ "$age" -ge 0 ] && [ "$age" -lt 86400 ] || return 1
  [ -d ".lab/evidence/$1-$commit-$at" ]
}

# kept: prints the newest folder in which a release of $tag's commit left its
# advisories, or nothing.
kept() {
  for folder in .lab/evidence/release-"$(git rev-parse "$tag^{commit}")"-*; do
    [ ! -f "$folder/advisories.md" ] || printf '%s\n' "$folder"
  done | sort | tail -n 1
}

# page: creates or updates $tag's GitHub release page from the changelog
# section stored in the tag and the advisories kept at its release, and
# attaches the file of its parts. git's own credential goes to curl on
# standard input, never into a file or onto a command line.
page() {
  # Asked for the page of a tag it does not have, GitHub creates the tag.
  git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null ||
    die "$tag is not a tag on GitHub"
  # The local tags may be stale when the page is made on another day.
  git fetch --quiet --tags origin || die 'cannot fetch the tags from GitHub'
  notes=$(git show "$tag:CHANGELOG.md" | awk -v head="## $tag " '
    /^## / { on = index($0, head) == 1; next }
    on && (some || NF) { some = 1; print }')
  [ -n "$notes" ] || die "the CHANGELOG.md of $tag has no section for $tag"

  token=$(printf 'protocol=https\nhost=github.com\n\n' |
    GIT_TERMINAL_PROMPT=0 git credential fill 2>/dev/null | sed -n 's/^password=//p')
  [ -n "$token" ] || die 'git has no credential for github.com'
  github() {
    printf 'header = "Authorization: Bearer %s"\n' "$token" |
      curl --silent --show-error --config - --header 'Accept: application/vnd.github+json' "$@"
  }

  release=$(github "$api/releases/tags/$tag")
  told=$(kept)
  parts=belvedere-$tag.cdx.json
  if [ -n "$told" ]; then
    notes="$notes

### Known advisories

What was known of this release's parts on the day it was made. [SECURITY.md](https://github.com/${api#https://api.github.com/repos/}/blob/main/SECURITY.md) has the current list, and explains it.$(
      [ ! -f "$told/$parts" ] || printf ' The file %s below lists every part, for tools that read CycloneDX.' "\`$parts\`"
    )

$(cat "$told/advisories.md")"
  else
    case $release in
    *'### Known advisories'*) die "the page of $tag has advisories, and this computer does not have them to write it again" ;;
    esac
  fi

  latest=false
  [ "$(git tag --list 'v*' | newest)" != "$tag" ] || latest=true
  body=$(mktemp)
  trap 'rm -f "$body"' EXIT
  {
    printf '{"tag_name":"%s","name":"%s","make_latest":"%s","body":"' "$tag" "$tag" "$latest"
    printf '%s\n' "$notes" |
      sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' -e "s/$(printf '\t')/\\\\t/g" |
      awk '{ printf "%s\\n", $0 }'
    printf '"}\n'
  } >"$body"

  # of_page: the ID of the release page that $release describes.
  of_page() {
    printf '%s\n' "$release" | sed -n 's/^  "id": \([0-9][0-9]*\),$/\1/p' | head -n 1
  }
  id=$(of_page)
  if [ -n "$id" ]; then
    github --fail --output /dev/null --request PATCH --data-binary "@$body" "$api/releases/$id" ||
      die "GitHub rejected the release page of $tag"
  else
    github --fail --output /dev/null --request POST --data-binary "@$body" "$api/releases" ||
      die "GitHub rejected the release page of $tag"
  fi
  # A file there already is never replaced. GitHub says what it has: any
  # other content, or none, is not this release's file.
  if [ -n "$told" ] && [ -f "$told/$parts" ]; then
    release=$(github "$api/releases/tags/$tag")
    case $release in
    *"\"name\": \"$parts\""*) ;;
    *)
      github --fail --output /dev/null --request POST --header 'Content-Type: application/json' --data-binary "@$told/$parts" \
        "https://uploads.github.com/${api#https://api.github.com/}/releases/$(of_page)/assets?name=$parts" ||
        die "GitHub rejected the file $parts"
      release=$(github "$api/releases/tags/$tag")
      ;;
    esac
    case $release in
    *"\"digest\": \"sha256:$(sha256sum <"$told/$parts" | cut -c1-64)\""*) ;;
    *) die "the file $parts on GitHub is not the one in $told" ;;
    esac
  fi
  printf 'release: the release page of %s is on GitHub\n' "$tag"
}

only=
if [ "${1:-}" = page ]; then
  only=page
  shift
fi
tag=${1:-}
if [ -z "$tag" ] || [ "$(printf '%s\n' "$tag" | newest)" != "$tag" ]; then
  die 'usage: scripts/release.sh [page] vMAJOR.MINOR.PATCH'
fi
repository
if [ -n "$only" ]; then
  page
  exit
fi

[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || die 'the current branch is not main'
[ -z "$(git status --porcelain)" ] || die 'the working tree is not clean'

# A tag carries its tagger's email address into a public repository.
case $(git config user.email) in
*@users.noreply.github.com) ;;
*) die 'the tagger is not a GitHub noreply address: set user.email in this repository' ;;
esac

git fetch --quiet --tags origin main
head=$(git rev-parse HEAD)
[ "$head" = "$(git rev-parse origin/main)" ] || die 'main is not at the same commit as origin/main'

# A kiosk only ever moves to a higher tag, so a lower one would never run.
last=$(git tag --list 'v*' | newest)
if [ -n "$last" ]; then
  if [ "$tag" = "$last" ] || [ "$(printf '%s\n%s\n' "$tag" "$last" | newest)" != "$tag" ]; then
    die "$tag is not higher than $last, the newest release"
  fi
fi

# The release's section must come first, so none of its changes are left
# under another heading.
case $(grep -m 1 '^## ' CHANGELOG.md) in
"## $tag "*) ;;
*) die "CHANGELOG.md does not begin with the section for $tag" ;;
esac

protected

for run in check e2e; do
  if receipt "$run"; then
    printf 'release: scripts/lab/%s passed on this commit within a day, and is not repeated\n' "$run"
  else
    sh "scripts/lab/$run"
    receipt "$run" || die "scripts/lab/$run left no receipt for this commit"
  fi
done

# Advisories inform and gate nothing, nor does a scan that could not run. They
# are kept beside the runs' records, so that the page can be made again as it
# was.
told=.lab/evidence/release-$head-$(date +%s)
printf '\nrelease: the advisories known for the parts of this release:\n'
if sh scripts/lab/advisories "$tag"; then
  mv .lab/advisories "$told"
  mv "$told/parts.cdx.json" "$told/belvedere-$tag.cdx.json"
else
  mkdir -p "$told"
  echo '**NOT SCANNED.** The scans could not run, so nothing is known, which is not the same as nothing found.' |
    tee "$told/advisories.md"
fi
printf '\n'

# The lab tested the working tree, so the tree must still match the commit.
if [ -n "$(git status --porcelain)" ] || [ "$(git rev-parse HEAD)" != "$head" ]; then
  die 'the working tree changed while the lab ran'
fi

git tag --annotate --message "$tag" "$tag"
# Delete a tag that did not reach GitHub, so the next attempt can use it.
git push origin "$tag" || {
  git tag --delete "$tag"
  die 'the push failed, and the local tag was deleted'
}
printf 'release: %s is on GitHub, at %s\n' "$tag" "$head"
# The tag is the release whatever happens to its page. A subshell, so that
# whatever stops the page step, the message below still says so.
(page) ||
  die "the release page was not created, for the reason above. $tag is released all the same: to create its page, run scripts/release.sh page $tag"
