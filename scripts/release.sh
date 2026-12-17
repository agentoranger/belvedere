#!/bin/sh
# The only way to make a release:
#
#   scripts/release.sh vMAJOR.MINOR.PATCH
#
# It refuses a working tree that is not clean and identical to origin/main,
# runs the check and the end-to-end run in the lab against that tree, unless
# the lab has recorded in the last day that they passed on that commit, and
# creates and pushes the annotated tag only when both pass. The tag
# therefore means "this commit passed", and every kiosk builds it on its
# next update run. Finally it creates the release's page on GitHub, which
# contains the release's section of the changelog.
#
#   scripts/release.sh page vMAJOR.MINOR.PATCH
#
# creates only that page, for a tag that is already on GitHub, or updates it
# from the changelog in the tag: for a release whose page could not be
# created, or never was.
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

# page creates the GitHub release page of a tag, named after the tag, with
# the tag's section of the changelog as stored in the tag, or updates the
# page if it exists. The credential is the one git pushes with: it is read
# from git, kept in a variable and passed to curl on its standard input, so
# that it is never in a file or on a command line.
page() {
  # Asked for the page of a tag it does not have, GitHub creates the tag.
  git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null ||
    die "$tag is not a tag on GitHub"
  # The notes and the newest release are read from the local tags, which
  # may be out of date when the page is made by itself on another day.
  git fetch --quiet --tags origin
  notes=$(git show "$tag:CHANGELOG.md" | awk -v head="## $tag " '
    /^## / { on = index($0, head) == 1; next }
    on && (some || NF) { some = 1; print }')
  [ -n "$notes" ] || die "the CHANGELOG.md of $tag has no section for $tag"

  origin=$(git remote get-url origin)
  case $origin in
  https://github.com/*/*) ;;
  *) die 'origin is not a repository on GitHub, over HTTPS' ;;
  esac
  api=${origin#https://github.com/}
  api=https://api.github.com/repos/${api%.git}/releases

  token=$(printf 'protocol=https\nhost=github.com\n\n' |
    GIT_TERMINAL_PROMPT=0 git credential fill 2>/dev/null | sed -n 's/^password=//p')
  [ -n "$token" ] || die 'git has no credential for github.com'
  github() {
    printf 'header = "Authorization: Bearer %s"\n' "$token" |
      curl --silent --show-error --config - --header 'Accept: application/vnd.github+json' "$@"
  }

  # The newest release is the one GitHub shows as the latest.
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

  id=$(github "$api/tags/$tag" | sed -n 's/^  "id": \([0-9][0-9]*\),$/\1/p' | head -n 1)
  if [ -n "$id" ]; then
    github --fail --output /dev/null --request PATCH --data-binary "@$body" "$api/$id" ||
      die "GitHub rejected the release page of $tag"
  else
    github --fail --output /dev/null --request POST --data-binary "@$body" "$api" ||
      die "GitHub rejected the release page of $tag"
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

# A release documents its changes for the people who run kiosks. Its section
# must be the first in the changelog, so that none of its changes are left
# under another heading.
case $(grep -m 1 '^## ' CHANGELOG.md) in
"## $tag "*) ;;
*) die "CHANGELOG.md does not begin with the section for $tag" ;;
esac

# The lab records the commit that passed a run, when the working tree was
# exactly that commit (lab_passed in scripts/lab/lib.sh). A run that passed
# on this commit in the last day is not repeated: the same tree would be
# tested the same way a second time. After a day it is, because the lab
# installs the packages and the Go patch release of the day it runs.
for run in check e2e; do
  at=0
  if [ -f ".lab/passed-$run" ]; then
    read -r commit at <".lab/passed-$run" || at=0
    [ "$commit" = "$head" ] || at=0
  fi
  age=$((($(date +%s) - at) / 60))
  if [ "$age" -lt 1440 ]; then
    printf 'release: scripts/lab/%s passed on this commit %d minutes ago, and is not repeated\n' "$run" "$age"
  else
    sh "scripts/lab/$run"
  fi
done

# The lab tested the working tree, so the tree must still match the commit.
if [ -n "$(git status --porcelain)" ] || [ "$(git rev-parse HEAD)" != "$head" ]; then
  die 'the working tree changed while the lab ran'
fi
git tag --annotate --message "$tag" "$tag"
# A tag that did not reach GitHub is deleted, so that the next attempt finds
# no release with that number.
git push origin "$tag" || {
  git tag --delete "$tag"
  die 'the push failed, and the local tag was deleted'
}
printf 'release: %s is on GitHub, at %s\n' "$tag" "$head"
# The tag is the release, and remains valid whatever happens to its page.
# The page step runs in a subshell, so that whatever stops it, the person
# reads right after the pushed tag that the release stands and how to make
# the page.
(page) ||
  die "the release page was not created, for the reason above. $tag is released all the same: to create its page, run scripts/release.sh page $tag"
