// Package scripts tests scripts/release.sh with git itself, against a
// repository that stands for GitHub's, and with stand-ins for GitHub's API,
// the lab and the clock.
package scripts

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	now = 1_800_000_000
	api = "repos/example/kiosk/"

	// What GitHub's API answers for a protected repository, cut down.
	branchRules = "[\n  {\n    \"type\": \"deletion\"\n  },\n  {\n    \"type\": \"non_fast_forward\"\n  }\n]\n"
	rulesets    = "[\n  {\n    \"id\": 11,\n    \"target\": \"branch\"\n  },\n  {\n    \"id\": 12,\n    \"target\": \"tag\"\n  }\n]\n"
	branchSet   = "{\n  \"id\": 11,\n  \"target\": \"branch\",\n  \"enforcement\": \"active\"\n}\n"
	tagSet      = "{\n  \"id\": 12,\n  \"target\": \"tag\",\n  \"enforcement\": \"active\",\n  \"conditions\": {\n    \"ref_name\": {\n      \"exclude\": [\n\n      ],\n" +
		"      \"include\": [\n        \"refs/tags/v*\"\n      ]\n    }\n  },\n  \"rules\": [\n    {\n      \"type\": \"deletion\"\n    },\n    {\n      \"type\": \"update\"\n    }\n  ]\n}\n"
)

// The stand-ins. curl answers from a file named by the URL's path and fails
// without one, as with --fail. A request that changes something is recorded,
// with what it sent, and what a signed-in reader then sees of the release
// page is in the file page. A lab run leaves its receipt as lab_passed does.
const (
	curl = `file=
for last; do
  case $last in @*) file=${last#@} ;; esac
done
name=$(printf '%s' "${last#https://*.github.com/}" | tr '/?=' ___)
case " $* " in
*' --request '*)
  cat >/dev/null
  [ ! -e "$STAND/refused" ] || exit 22
  echo "$name" >>"$STAND/changed"
  cp "$file" "$STAND/sent"
  case $name in
  *_assets_name_*)
    cp "$file" "$STAND/attached"
    printf '      "name": "%s",\n      "digest": "sha256:%s"\n' "${name##*_name_}" "$(sha256sum <"$file" | cut -c1-64)" >>"$STAND/page"
    ;;
  *)
    cp "$file" "$STAND/body"
    [ -e "$STAND/page" ] || printf '{\n  "id": 77,\n' >"$STAND/page"
    ;;
  esac
  exit 0
  ;;
*' --config '*) cat >/dev/null; cat "$STAND/page" 2>/dev/null; exit 0 ;;
*Authorization*) echo 'the rules were read signed in' >&2; exit 1 ;;
esac
cat "$STAND/$name"
`
	date = "echo $NOW\n"
	lab  = `run=${0##*/}
echo "$run" >>"$STAND/ran"
mkdir -p ".lab/evidence/$run-$(git rev-parse HEAD)-$NOW"
echo "$(git rev-parse HEAD) $NOW" >".lab/passed-$run"
`
	advisories = `[ ! -e "$STAND/unscanned" ] || exit 1
echo "one advisory for $1"
mkdir .lab/advisories
printf 'Scanned.\n\n| "One" | a\\b |\n' >.lab/advisories/advisories.md
echo "the parts of $1" >.lab/advisories/parts.cdx.json
`
)

// desk is a clone at a commit ready to be released, and its stand-ins.
type desk struct {
	t           *testing.T
	tree, stand string
	head        string
}

func newDesk(t *testing.T) *desk {
	t.Helper()
	folder := t.TempDir()
	d := &desk{t: t, tree: filepath.Join(folder, "tree"), stand: filepath.Join(folder, "stand")}
	script, err := os.ReadFile("release.sh")
	if err != nil {
		t.Fatal(err)
	}
	d.write(filepath.Join(d.tree, "scripts/release.sh"), string(script))
	for _, run := range []string{"check", "e2e"} {
		d.write(filepath.Join(d.tree, "scripts/lab", run), lab)
	}
	d.write(filepath.Join(d.tree, "scripts/lab/advisories"), advisories)
	d.write(filepath.Join(d.tree, ".gitignore"), ".lab\n")
	d.write(filepath.Join(d.tree, "CHANGELOG.md"), "# Changelog\n\n## v1.0.0 (2027-01-15)\n\nThe first.\n")
	d.write(filepath.Join(d.stand, "bin/curl"), "#!/bin/sh\n"+curl)
	d.write(filepath.Join(d.stand, "bin/date"), "#!/bin/sh\n"+date)
	for name, answer := range map[string]string{"rules/branches/main": branchRules, "rulesets": rulesets, "rulesets/11": branchSet, "rulesets/12": tagSet} {
		d.answer(name, answer)
	}
	github := filepath.Join(folder, "github.git")
	d.git("init", "--quiet", "--bare", "--initial-branch=main", github)
	d.git("init", "--quiet", "--initial-branch=main", ".")
	d.git("config", "user.name", "someone")
	d.git("config", "user.email", "someone@users.noreply.github.com")
	d.git("config", "url."+github+".insteadOf", "https://github.com/example/kiosk.git")
	d.git("config", "credential.helper", "!echo username=someone; echo password=secret; :")
	d.git("remote", "add", "origin", "https://github.com/example/kiosk.git")
	d.git("add", ".")
	d.git("commit", "--quiet", "--message", "The first")
	d.git("push", "--quiet", "origin", "main")
	d.head = strings.TrimSpace(d.git("rev-parse", "HEAD"))
	return d
}

func (d *desk) write(name, body string) {
	d.t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		d.t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(body), 0o755); err != nil {
		d.t.Fatal(err)
	}
}

// answer sets what GitHub's API answers for a path of the repository.
func (d *desk) answer(path, body string) {
	d.t.Helper()
	d.write(filepath.Join(d.stand, strings.ReplaceAll(api+path, "/", "_")), body)
}

// receipt leaves the receipt of a run, and its records.
func (d *desk) receipt(run, line string) {
	d.t.Helper()
	d.write(filepath.Join(d.tree, ".lab/passed-"+run), line)
	d.write(filepath.Join(d.tree, ".lab/evidence", run+"-"+strings.ReplaceAll(strings.TrimSpace(line), " ", "-"), "records"), "")
}

func (d *desk) command(name string, args ...string) (string, error) {
	command := exec.CommandContext(d.t.Context(), name, args...)
	command.Dir = d.tree
	command.Env = append(os.Environ(), "PATH="+filepath.Join(d.stand, "bin")+":"+os.Getenv("PATH"), "STAND="+d.stand,
		fmt.Sprintf("NOW=%d", now), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	out, err := command.CombinedOutput()
	return string(out), err
}

func (d *desk) git(args ...string) string {
	d.t.Helper()
	out, err := d.command("git", args...)
	if err != nil {
		d.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return out
}

// release runs the script, and returns its output and the lab runs it made.
// It fails the test unless a tag reached GitHub exactly when the script
// succeeded.
func (d *desk) release() (out, ran string, ok bool) {
	d.t.Helper()
	out, err := d.command("sh", "scripts/release.sh", "v1.0.0")
	made, _ := os.ReadFile(filepath.Join(d.stand, "ran"))
	if tagged := d.git("ls-remote", "--tags", "origin") != ""; tagged != (err == nil) {
		d.t.Errorf("the tag reached GitHub: %v, with the script's result %v:\n%s", tagged, err, out)
	}
	return out, strings.Join(strings.Fields(string(made)), " "), err == nil
}

// left returns a file that the stand-ins left, or "" for none.
func (d *desk) left(name string) string {
	body, _ := os.ReadFile(filepath.Join(d.stand, name))
	return string(body)
}

// What a release changes on GitHub besides the tag, as curl records it.
const (
	made     = "repos_example_kiosk_releases\n"
	updated  = "repos_example_kiosk_releases_77\n"
	attached = "repos_example_kiosk_releases_77_assets_name_belvedere-v1.0.0.cdx.json\n"
)

// notes reads the text of the release page that was sent last.
func (d *desk) notes() string {
	d.t.Helper()
	var page struct {
		Tag    string `json:"tag_name"`
		Latest string `json:"make_latest"`
		Body   string `json:"body"`
	}
	if err := json.Unmarshal([]byte(d.left("body")), &page); err != nil || page.Tag != "v1.0.0" || page.Latest != "true" {
		d.t.Errorf("the page sent is for the tag %q, newest %s, error %v; want v1.0.0 as the newest", page.Tag, page.Latest, err)
	}
	return page.Body
}

// A release tags the commit after both runs, tells the advisories, and makes
// its page with them and with the file of its parts.
func TestReleaseRunsTheLabAndPublishesTheAdvisories(t *testing.T) {
	t.Parallel()
	d := newDesk(t)
	out, ran, ok := d.release()
	if !ok || ran != "check e2e" || !strings.Contains(out, "the advisories known for the parts of this release:\none advisory for v1.0.0\n") {
		t.Errorf("released %v after the runs %q, want both runs and the advisories:\n%s", ok, ran, out)
	}
	if got := d.left("changed"); got != made+attached {
		t.Errorf("changed on GitHub: %q, want the new release page and its file", got)
	}
	if got := d.left("attached"); got != "the parts of v1.0.0\n" {
		t.Errorf("attached %q, want the parts of the release", got)
	}
	notes := d.notes()
	for _, want := range []string{"The first.\n\n### Known advisories\n\n", "(https://github.com/example/kiosk/blob/main/SECURITY.md)", "`belvedere-v1.0.0.cdx.json` below", "Scanned.\n\n| \"One\" | a\\b |\n"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the page lacks %q:\n%s", want, notes)
		}
	}
	// The page made again is the same, and its file is not sent again.
	if out, err := d.command("sh", "scripts/release.sh", "page", "v1.0.0"); err != nil || d.left("changed") != made+attached+updated || d.notes() != notes {
		t.Errorf("the page made again: %v, changed %q, want the same page and nothing else:\n%s", err, d.left("changed"), out)
	}
}

// The tag is the release, so what stops the page is completed later, from
// what was kept, and never replaces what is published.
func TestPageIsCompletedFromWhatTheReleaseKept(t *testing.T) {
	t.Parallel()
	d := newDesk(t)
	d.write(filepath.Join(d.stand, "refused"), "")
	out, err := d.command("sh", "scripts/release.sh", "v1.0.0")
	if err == nil || !strings.Contains(out, "v1.0.0 is released all the same") || d.git("ls-remote", "--tags", "origin") == "" {
		t.Fatalf("error %v, want a failure that says the tag is released:\n%s", err, out)
	}
	if err := os.Remove(filepath.Join(d.stand, "refused")); err != nil {
		t.Fatal(err)
	}
	page := func() (string, error) { return d.command("sh", "scripts/release.sh", "page", "v1.0.0") }
	if out, err := page(); err != nil || d.left("changed") != made+attached || !strings.Contains(d.notes(), "Scanned.") {
		t.Errorf("the page after the failure: %v, changed %q, want the page and its file:\n%s", err, d.left("changed"), out)
	}
	// Another file under the name is reported, not replaced.
	good := d.left("page")
	d.write(filepath.Join(d.stand, "page"), strings.Replace(good, "sha256:", "sha256:0", 1))
	if out, err := page(); err == nil || !strings.Contains(out, "on GitHub is not the one in") || strings.Count(d.left("changed"), attached) != 1 {
		t.Errorf("with another file on GitHub: error %v, want a failure and no second file:\n%s", err, out)
	}
	// A computer without the kept advisories would publish the page without
	// them.
	d.write(filepath.Join(d.stand, "page"), good+"### Known advisories")
	if err := os.RemoveAll(filepath.Join(d.tree, ".lab/evidence")); err != nil {
		t.Fatal(err)
	}
	before := d.left("changed")
	if out, err := page(); err == nil || !strings.Contains(out, "does not have them") || d.left("changed") != before {
		t.Errorf("without the kept advisories: error %v, want a failure that changes nothing:\n%s", err, out)
	}
	// The page of a release from before there were any is made as it was.
	d.write(filepath.Join(d.stand, "page"), "{\n  \"id\": 77,\n")
	if out, err := page(); err != nil || strings.Contains(d.notes(), "advisories") {
		t.Errorf("the page of an earlier release: %v, want the changelog alone:\n%s", err, out)
	}
}

// Only a receipt that says for certain that the commit passed within the
// last day stands for a run.
func TestReceiptStandsForARunForADay(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		line string // HEAD stands for the commit
		kept bool
	}{
		"just made":            {fmt.Sprintf("HEAD %d\n", now), true},
		"a second under a day": {fmt.Sprintf("HEAD %d\n", now-86399), true},
		"a day old":            {fmt.Sprintf("HEAD %d\n", now-86400), false},
		"a second ahead":       {fmt.Sprintf("HEAD %d\n", now+1), false},
		"another commit":       {fmt.Sprintf("%040d %d\n", 1, now), false},
		"no time":              {"HEAD\n", false},
		"no number":            {"HEAD 18e8\n", false},
		"an octal number":      {"HEAD 01800000000\n", false},
		"empty":                {"", false},
		"more than two words":  {fmt.Sprintf("HEAD %d %d\n", now, now), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newDesk(t)
			d.receipt("check", strings.Replace(test.line, "HEAD", d.head, 1))
			d.receipt("e2e", fmt.Sprintf("%s %d\n", d.head, now-60))
			want := "check"
			if test.kept {
				want = ""
			}
			if out, ran, ok := d.release(); !ok || ran != want {
				t.Errorf("released %v after the runs %q, want %q:\n%s", ok, ran, want, out)
			}
		})
	}
	t.Run("without its records", func(t *testing.T) {
		t.Parallel()
		d := newDesk(t)
		d.write(filepath.Join(d.tree, ".lab/passed-check"), fmt.Sprintf("%s %d\n", d.head, now))
		if out, ran, ok := d.release(); !ok || ran != "check e2e" {
			t.Errorf("released %v after the runs %q, want both runs:\n%s", ok, ran, out)
		}
	})
}

// An advisory, or a scan that could not run, gates nothing.
func TestReleaseGoesOnWithoutAScan(t *testing.T) {
	t.Parallel()
	d := newDesk(t)
	d.write(filepath.Join(d.stand, "unscanned"), "")
	out, _, ok := d.release()
	if !ok || !strings.Contains(out, "NOT SCANNED") || d.left("changed") != made {
		t.Errorf("released %v, changed %q, want the release, NOT SCANNED, and the page without a file:\n%s", ok, d.left("changed"), out)
	}
	if notes := d.notes(); !strings.Contains(notes, "### Known advisories\n\n") || !strings.Contains(notes, "**NOT SCANNED.**") || strings.Contains(notes, "cdx.json") {
		t.Errorf("the page does not say NOT SCANNED, or names a file it does not have:\n%s", notes)
	}
}

// Kiosks build what the newest tag names, so nothing is released, and no
// lab time is spent, while GitHub would let main or a release tag be
// changed, or does not say.
func TestNothingIsReleasedWithoutGitHubsProtection(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ path, old, new, want string }{
		"main can be deleted":         {"rules/branches/main", "deletion", "creation", `main has no active "deletion" rule`},
		"main can be overwritten":     {"rules/branches/main", "non_fast_forward", "creation", `main has no active "non_fast_forward" rule`},
		"a tag can be deleted":        {"rulesets/12", "deletion", "creation", "no active ruleset"},
		"a tag can be moved":          {"rulesets/12", `"update"`, `"creation"`, "no active ruleset"},
		"the tags' rules are off":     {"rulesets/12", "active", "evaluate", "no active ruleset"},
		"other tags are protected":    {"rulesets/12", "refs/tags/v*", "refs/tags/w*", "no active ruleset"},
		"some release tags are not":   {"rulesets/12", "[\n\n", "[\n\"refs/tags/v1*\"\n", "no active ruleset"},
		"there are no rulesets":       {"rulesets", rulesets, "[]\n", "no active ruleset"},
		"GitHub does not say of main": {"rules/branches/main", "", "", "cannot read GitHub's protection"},
		"GitHub does not say of tags": {"rulesets", "", "", "cannot read GitHub's protection"},
		"GitHub does not say of one":  {"rulesets/12", "", "", "cannot read GitHub's protection"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newDesk(t)
			file := filepath.Join(d.stand, strings.ReplaceAll(api+test.path, "/", "_"))
			if test.old == "" {
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
			} else {
				body, err := os.ReadFile(file)
				if err != nil || !strings.Contains(string(body), test.old) {
					t.Fatalf("the answer lacks %q, error %v", test.old, err)
				}
				d.answer(test.path, strings.Replace(string(body), test.old, test.new, 1))
			}
			if out, ran, ok := d.release(); ok || ran != "" || !strings.Contains(out, test.want) {
				t.Errorf("released %v after the runs %q, want neither and %q:\n%s", ok, ran, test.want, out)
			}
		})
	}
}
