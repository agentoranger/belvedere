#!/bin/sh
# The only way to make a release:
#
#   scripts/release.sh vMAJOR.MINOR.PATCH
#
# On a clean tree identical to origin/main, whose branch and release tags
# GitHub protects, it runs the check and the end-to-end run in the lab
# (unless each passed on these files within a day), makes the security
# assessment of the release, and only then pushes the annotated tag, which every
# kiosk builds on its next update run. Last it creates the GitHub release page
# from the release's changelog section and the assessment, with its files.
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

# passed RUN: prints the newest folder of records that a run left (lab_passed
# in scripts/lab/lib.sh) when it passed on exactly the files of $head, less
# than a day ago, or nothing. It is the files that were tested, so a run
# before they were committed counts. After a day the lab's packages and Go
# patch release may have changed. The end-to-end run also depends on the
# release it updates from, which must still be the newest. Records from a
# time ahead of the clock, or without the file that the scans or a later
# reader need, count for nothing, and the run is made again.
passed() {
  for folder in ".lab/evidence/$1-$tree"-*; do
    at=${folder##*-}
    case $at in
    '' | 0* | *[!0-9]*) continue ;;
    esac
    age=$(($(date +%s) - at))
    if [ "$age" -lt 0 ] || [ "$age" -ge 86400 ]; then
      continue
    fi
    case $1 in
    check) [ ! -s "$folder/build.txt" ] || printf '%s\n' "$folder" ;;
    *)
      if [ -s "$folder/kiosk.txt" ] && [ "$(cat "$folder/previous.txt" 2>/dev/null)" = "$last" ]; then
        printf '%s\n' "$folder"
      fi
      ;;
    esac
  done | sort | tail -n 1
}

# kept: prints the newest folder in which a release of $tag's commit left its
# security assessment, or nothing.
kept() {
  for folder in .lab/evidence/release-"$(git rev-parse "$tag^{commit}")"-*; do
    [ ! -f "$folder/assessment.md" ] || printf '%s\n' "$folder"
  done | sort | tail -n 1
}

# files: prints the path of each file that $told has for the release page.
files() {
  for file in "$told/belvedere-$tag".*.json; do
    [ ! -f "$file" ] || printf '%s\n' "$file"
  done
}

# compose: prints the release page: the changelog section, with what an
# administrator must do above its first heading, the assessment kept in $told,
# and the release's files. A change that needs a step of its own is listed in
# the changelog under "Required actions".
compose() {
  action=No
  case $(cat "$told/notice.md")$notes in *'[!WARNING]'* | *'### Required actions'*) action=Yes ;; esac
  printf '%s\n' "$notes" | awk -v action="$action" -v notice="$told/notice.md" '
    function head() {
      print "**Administrator action required:** " action "\n"
      while ((getline line <notice) > 0) print line
      done = 1
    }
    /^### / && !done { head() }
    { print }
    END { if (!done) { print ""; head() } }'
  printf '\n### Security assessment\n\n'
  cat "$told/assessment.md"
  site=https://github.com/${api#https://api.github.com/repos/}
  if [ -n "$(files)" ]; then
    printf '\n### Release assets\n\n| File | Purpose | SHA-256 |\n| --- | --- | --- |\n'
    files | while read -r file; do
      case $file in
      *.cdx.json) purpose='Software bill of materials (CycloneDX)' ;;
      *.openvex.json) purpose='Vulnerability applicability and justification (OpenVEX)' ;;
      *) purpose='Complete security assessment (JSON)' ;;
      esac
      printf '| [%s](%s) | %s | %s |\n' "${file##*/}" "$site/releases/download/$tag/${file##*/}" \
        "$purpose" "\`$(sha256sum <"$file" | cut -c1-64)\`"
    done
  fi
  printf '\n### Security resources\n\n- [%s](%s)\n- [%s](%s)\n- [%s](%s)\n' \
    'Current security assessment' "$site/blob/main/SECURITY.md#current-assessment" \
    'Vulnerability management policy and terminology' "$site/blob/main/SECURITY.md" \
    'Report a vulnerability' "$site/security/advisories/new"
}

# page: creates or updates $tag's GitHub release page from the changelog
# section on GitHub's main, where a mistake in the text can still be
# corrected, and the assessment kept at the release, and attaches its files.
# git's own credential goes to curl on standard input, never into a file or
# onto a command line.
page() {
  # Asked for the page of a tag it does not have, GitHub creates the tag.
  git ls-remote --exit-code --tags origin "refs/tags/$tag" >/dev/null ||
    die "$tag is not a tag on GitHub"
  # What is here may be stale when the page is made on another day.
  git fetch --quiet --tags origin || die 'cannot fetch from GitHub'
  notes=$(git show origin/main:CHANGELOG.md | awk -v head="## $tag " '
    /^## / { on = index($0, head) == 1; next }
    on && (some || NF) { some = 1; print }')
  [ -n "$notes" ] || die "the CHANGELOG.md on GitHub has no section for $tag"

  token=$(printf 'protocol=https\nhost=github.com\n\n' |
    GIT_TERMINAL_PROMPT=0 git credential fill 2>/dev/null | sed -n 's/^password=//p')
  [ -n "$token" ] || die 'git has no credential for github.com'
  github() {
    printf 'header = "Authorization: Bearer %s"\n' "$token" |
      curl --silent --show-error --config - --header 'Accept: application/vnd.github+json' "$@"
  }

  release=$(github "$api/releases/tags/$tag")
  told=$(kept)
  if [ -n "$told" ]; then
    notes=$(compose)
  else
    case $release in
    *'### Security assessment'*) die "the page of $tag has a security assessment, and this computer does not have it to write it again" ;;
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
  [ -z "$told" ] || for file in $(files); do
    name=${file##*/}
    release=$(github "$api/releases/tags/$tag")
    case $release in
    *"\"name\": \"$name\""*) ;;
    *)
      github --fail --output /dev/null --request POST --header 'Content-Type: application/json' --data-binary "@$file" \
        "https://uploads.github.com/${api#https://api.github.com/}/releases/$(of_page)/assets?name=$name" ||
        die "GitHub rejected the file $name"
      release=$(github "$api/releases/tags/$tag")
      ;;
    esac
    case $release in
    *"\"digest\": \"sha256:$(sha256sum <"$file" | cut -c1-64)\""*) ;;
    *) die "the file $name on GitHub is not the one in $told" ;;
    esac
  done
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
tree=$(git rev-parse 'HEAD^{tree}')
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

runs=
for run in check e2e; do
  records=$(passed "$run")
  if [ -n "$records" ]; then
    printf 'release: scripts/lab/%s passed on these files within a day, and is not repeated\n' "$run"
  else
    sh "scripts/lab/$run"
    records=$(passed "$run")
    [ -n "$records" ] || die "scripts/lab/$run left no records of a pass on this commit"
  fi
  runs="$runs ${records##*/}"
done

# Advisories inform and gate nothing, nor does an assessment that could not be
# made. It is of the packages and the Caddy that this commit's own end-to-end
# run had, whose records the loop ended with, and is kept beside those records,
# so that the page can be made again as it was.
told=.lab/evidence/release-$head-$(date +%s)
printf '\nrelease: the security assessment of this release:\n'
if sh scripts/lab/advisories "$tag" "$records/kiosk.txt"; then
  mv .lab/advisories "$told"
else
  echo 'release: the assessment could not be made, and the release page says so'
  mkdir -p "$told"
  printf '> [!IMPORTANT]\n> **Security assessment incomplete**\n>\n> %s\n\n' \
    'Not scanned. The absence of findings does not indicate the absence of vulnerabilities.' >"$told/notice.md"
  echo '**Not scanned.** No assessment is available for this release.' >"$told/assessment.md"
fi
printf 'release %s\ncommit %s\nruns%s\n' "$tag" "$head" "$runs" >"$told/release.txt"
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
