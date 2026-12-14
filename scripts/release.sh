#!/bin/sh
# The only way a release is made:
#
#   scripts/release.sh vMAJOR.MINOR.PATCH
#
# It refuses a working tree that is not clean and level with origin/main,
# runs the check and the end-to-end run in the lab against that tree, and
# only when both pass makes the annotated tag and pushes it. The tag
# therefore means "this commit passed", and every kiosk builds it on its
# next update run. It ends with the release's page on GitHub, which holds
# the release's section of the changelog.
#
#   scripts/release.sh page vMAJOR.MINOR.PATCH
#
# makes that page alone, for a tag that is on GitHub, or brings it up to
# date with the changelog the tag holds: for a release whose page could not
# be made, or never was.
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

# page makes the release page of a tag on GitHub, named for the tag, with
# the tag's section of the changelog as the tag itself holds it, and brings
# a page that is there up to date. The credential is the one git pushes
# with: asked of git, kept in a variable and handed to curl on its standard
# input, so that it is in no file and on no command line.
page() {
  # GitHub makes a tag that it is asked for the page of and does not have.
  git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null ||
    die "$tag is not a tag on GitHub"
  # The notes and the newest release are read from the tags here, which a
  # page made by itself, on another day, may not have yet.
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
      die "GitHub did not take the page of $tag"
  else
    github --fail --output /dev/null --request POST --data-binary "@$body" "$api" ||
      die "GitHub did not take the page of $tag"
  fi
  printf 'release: the page of %s is on GitHub\n' "$tag"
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

[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || die 'this is not the branch main'
[ -z "$(git status --porcelain)" ] || die 'the working tree is not clean'

# A tag carries its tagger's address into a public repository.
case $(git config user.email) in
*@users.noreply.github.com) ;;
*) die 'the tagger is not a GitHub noreply address: set user.email in this repository' ;;
esac

git fetch --quiet --tags origin main
head=$(git rev-parse HEAD)
[ "$head" = "$(git rev-parse origin/main)" ] || die 'main is not level with origin/main'

# A kiosk only ever moves to a higher tag, so a lower one would never run.
last=$(git tag --list 'v*' | newest)
if [ -n "$last" ]; then
  if [ "$tag" = "$last" ] || [ "$(printf '%s\n%s\n' "$tag" "$last" | newest)" != "$tag" ]; then
    die "$tag is not higher than $last, the newest release"
  fi
fi

# A release says what it changed, for whoever runs a kiosk: its section is
# the changelog's first, so that nothing it brings is left under another
# heading.
case $(grep -m 1 '^## ' CHANGELOG.md) in
"## $tag "*) ;;
*) die "CHANGELOG.md does not begin with the section for $tag" ;;
esac

sh scripts/lab/check
sh scripts/lab/e2e

# What the lab tested was the working tree, so it has to be the commit still.
if [ -n "$(git status --porcelain)" ] || [ "$(git rev-parse HEAD)" != "$head" ]; then
  die 'the working tree changed while the lab ran'
fi
git tag --annotate --message "$tag" "$tag"
# A tag that did not reach GitHub is taken back, so that the next try finds
# no release of that number.
git push origin "$tag" || {
  git tag --delete "$tag"
  die 'the push failed, and the tag was taken back'
}
printf 'release: %s is on GitHub, at %s\n' "$tag" "$head"
# The tag is the release, and stands whatever becomes of its page.
page
