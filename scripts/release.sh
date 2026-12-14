#!/bin/sh
# The only way a release is made:
#
#   scripts/release.sh vMAJOR.MINOR.PATCH
#
# It refuses a working tree that is not clean and level with origin/main,
# runs the check and the end-to-end run in the lab against that tree, and
# only when both pass makes the annotated tag and pushes it. The tag
# therefore means "this commit passed", and every kiosk builds it on its
# next update run.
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

tag=${1:-}
if [ -z "$tag" ] || [ "$(printf '%s\n' "$tag" | newest)" != "$tag" ]; then
  die 'usage: scripts/release.sh vMAJOR.MINOR.PATCH'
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
