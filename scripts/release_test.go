// Package scripts tests scripts/release.sh with git itself, against a
// repository that stands for GitHub's, and with stand-ins for GitHub's API,
// the lab and the clock.
package scripts

import (
	"crypto/sha256"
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
// page is in the file page. A lab run leaves its records as lab_passed does.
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
records=".lab/evidence/$run-$(git rev-parse 'HEAD^{tree}')-$NOW"
mkdir -p "$records"
echo 'made now' | tee "$records/build.txt" >"$records/kiosk.txt"
git tag --list | tail -n 1 >"$records/previous.txt"
`
	advisories = `[ ! -e "$STAND/unscanned" ] || exit 1
echo "one advisory for $1"
cp "$2" "$STAND/listed"
mkdir .lab/advisories
printf '> [!WARNING]\n> Do this.\n\n' >.lab/advisories/notice.md
printf 'Scanned.\n\n| "One" | a\\b |\n' >.lab/advisories/assessment.md
for kind in cdx openvex security; do
  echo "the $kind of $1" >".lab/advisories/belvedere-$1.$kind.json"
done
`
)

// desk is a clone at a commit ready to be released, and its stand-ins.
type desk struct {
	t           *testing.T
	tree, stand string
	files       string // git's name for the files of the commit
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
	d.write(filepath.Join(d.tree, "CHANGELOG.md"), "# Changelog\n\n## v1.0.0 (2027-01-15)\n\nThe first.\n\n### Changes\n\n- One.\n")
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
	d.files = strings.TrimSpace(d.git("rev-parse", "HEAD^{tree}"))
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

// passed leaves the records of a run, in a folder named for what it tested
// and when. The end-to-end run updated from the release previous.
func (d *desk) passed(run, of, at, previous string) {
	d.t.Helper()
	for name, body := range map[string]string{"build.txt": "made at " + at, "kiosk.txt": "listed at " + at, "previous.txt": previous + "\n"} {
		d.write(filepath.Join(d.tree, ".lab/evidence", run+"-"+of+"-"+at, name), body)
	}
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
	made    = "repos_example_kiosk_releases\n"
	updated = "repos_example_kiosk_releases_77\n"
)

// attached is what the upload of the three files changes.
var attached = func() string {
	var all strings.Builder
	for _, kind := range []string{"cdx", "openvex", "security"} {
		all.WriteString("repos_example_kiosk_releases_77_assets_name_belvedere-v1.0.0." + kind + ".json\n")
	}
	return all.String()
}()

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

// A release tags the commit after both runs, tells the assessment, and makes
// its page with it: what an administrator must do first, and the files with
// their digests.
func TestReleaseRunsTheLabAndPublishesTheAssessment(t *testing.T) {
	t.Parallel()
	d := newDesk(t)
	out, ran, ok := d.release()
	if !ok || ran != "check e2e" || !strings.Contains(out, "the security assessment of this release:\none advisory for v1.0.0\n") {
		t.Errorf("released %v after the runs %q, want both runs and the assessment:\n%s", ok, ran, out)
	}
	if got := d.left("changed"); got != made+attached {
		t.Errorf("changed on GitHub: %q, want the new release page and its files", got)
	}
	if got := d.left("attached"); got != "the security of v1.0.0\n" {
		t.Errorf("attached %q last, want the assessment", got)
	}
	notes := d.notes()
	const start = "The first.\n\n**Administrator action required:** Yes\n\n> [!WARNING]\n> Do this.\n\n### Changes\n\n- One.\n\n### Security assessment\n\nScanned.\n\n| \"One\" | a\\b |\n\n### Release assets\n"
	if !strings.HasPrefix(notes, start) {
		t.Errorf("the page does not begin with\n%s\nbut is\n%s", start, notes)
	}
	for _, want := range []string{
		fmt.Sprintf("| [belvedere-v1.0.0.cdx.json](https://github.com/example/kiosk/releases/download/v1.0.0/belvedere-v1.0.0.cdx.json) | Software bill of materials (CycloneDX) | `%x` |\n", sha256.Sum256([]byte("the cdx of v1.0.0\n"))),
		"(https://github.com/example/kiosk/blob/main/SECURITY.md)",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("the page lacks %q:\n%s", want, notes)
		}
	}
	// The page made again is the same, and its files are not sent again.
	if out, err := d.command("sh", "scripts/release.sh", "page", "v1.0.0"); err != nil || d.left("changed") != made+attached+updated || d.notes() != notes {
		t.Errorf("the page made again: %v, changed %q, want the same page and nothing else:\n%s", err, d.left("changed"), out)
	}
	// A correction of the text on main reaches the page. A step that the
	// changelog asks for is an action as well.
	d.write(filepath.Join(d.tree, "CHANGELOG.md"), "## v1.0.0 (2027-01-15)\n\nCorrected.\n")
	d.git("commit", "--quiet", "--all", "--message", "Correct")
	d.git("push", "--quiet", "origin", "main")
	if out, err := d.command("sh", "scripts/release.sh", "page", "v1.0.0"); err != nil || !strings.HasPrefix(d.notes(), "Corrected.\n\n**Administrator action required:** Yes\n") {
		t.Errorf("the corrected page: %v, %s\n%s", err, d.notes(), out)
	}
}

// Without a warning only a step in the changelog needs an administrator.
func TestPageSaysWhetherAnActionIsRequired(t *testing.T) {
	t.Parallel()
	for heading, want := range map[string]string{"Changes": "No", "Required actions": "Yes"} {
		d := newDesk(t)
		d.write(filepath.Join(d.stand, "unscanned"), "")
		d.write(filepath.Join(d.tree, "CHANGELOG.md"), "## v1.0.0 (2027-01-15)\n\nThe first.\n\n### "+heading+"\n\n- One.\n")
		d.git("commit", "--quiet", "--all", "--message", "Another")
		d.git("push", "--quiet", "origin", "main")
		if out, _, ok := d.release(); !ok || !strings.Contains(d.notes(), "**Administrator action required:** "+want+"\n") {
			t.Errorf("%s: released %v, want the action %s:\n%s\n%s", heading, ok, want, d.notes(), out)
		}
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
	// Meanwhile a run of other files left its own list and assessment.
	d.write(filepath.Join(d.tree, ".lab/kiosk.txt"), "of other files")
	d.write(filepath.Join(d.tree, ".lab/advisories/assessment.md"), "Of other files.")
	page := func() (string, error) { return d.command("sh", "scripts/release.sh", "page", "v1.0.0") }
	if out, err := page(); err != nil || d.left("changed") != made+attached || !strings.Contains(d.notes(), "Scanned.") || strings.Contains(d.notes(), "Of other files.") {
		t.Errorf("the page after the failure: %v, changed %q, want the page and its file:\n%s", err, d.left("changed"), out)
	}
	// Another file under a name is reported, not replaced.
	good := d.left("page")
	d.write(filepath.Join(d.stand, "page"), strings.Replace(good, "sha256:", "sha256:0", 1))
	if out, err := page(); err == nil || !strings.Contains(out, "on GitHub is not the one in") || strings.Count(d.left("changed"), attached) != 1 {
		t.Errorf("with another file on GitHub: error %v, want a failure and no second file:\n%s", err, out)
	}
	// A computer without the kept assessment would publish the page without
	// it.
	d.write(filepath.Join(d.stand, "page"), good+"### Security assessment")
	if err := os.RemoveAll(filepath.Join(d.tree, ".lab/evidence")); err != nil {
		t.Fatal(err)
	}
	before := d.left("changed")
	if out, err := page(); err == nil || !strings.Contains(out, "does not have it") || d.left("changed") != before {
		t.Errorf("without the kept assessment: error %v, want a failure that changes nothing:\n%s", err, out)
	}
	// The page of a release from before there were any is made as it was.
	d.write(filepath.Join(d.stand, "page"), "{\n  \"id\": 77,\n")
	if out, err := page(); err != nil || d.notes() != "The first.\n\n### Changes\n\n- One.\n" {
		t.Errorf("the page of an earlier release: %v, want the changelog alone:\n%s", err, out)
	}
}

// Only records that say for certain that the files of the commit passed
// within the last day stand for a run.
func TestRecordsStandForARunForADay(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		of, at string // FILES stands for the commit's files
		kept   bool
	}{
		"just made":            {"FILES", fmt.Sprint(now), true},
		"a second under a day": {"FILES", fmt.Sprint(now - 86399), true},
		"a day old":            {"FILES", fmt.Sprint(now - 86400), false},
		"a second ahead":       {"FILES", fmt.Sprint(now + 1), false},
		"of other files":       {fmt.Sprintf("%040d", 1), fmt.Sprint(now), false},
		"no time":              {"FILES", "", false},
		"no number":            {"FILES", "18e8", false},
		"an octal number":      {"FILES", "01800000000", false},
		"more than a time":     {"FILES", fmt.Sprint(now, ".new"), false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newDesk(t)
			d.passed("check", strings.Replace(test.of, "FILES", d.files, 1), test.at, "")
			d.passed("e2e", d.files, fmt.Sprint(now-60), "")
			want := "check"
			if test.kept {
				want = ""
			}
			if out, ran, ok := d.release(); !ok || ran != want {
				t.Errorf("released %v after the runs %q, want %q:\n%s", ok, ran, want, out)
			}
		})
	}
	// An interrupted run, or a hand in the folder, can leave one without what
	// a later reader needs.
	for run, file := range map[string]string{"check": "build.txt", "e2e": "kiosk.txt"} {
		t.Run(run+" without its records", func(t *testing.T) {
			t.Parallel()
			d := newDesk(t)
			for _, one := range []string{"check", "e2e"} {
				d.passed(one, d.files, fmt.Sprint(now), "")
			}
			d.write(filepath.Join(d.tree, ".lab/evidence", fmt.Sprintf("%s-%s-%d", run, d.files, now), file), "")
			if out, ran, ok := d.release(); !ok || ran != run {
				t.Errorf("released %v after the runs %q, want %q again:\n%s", ok, ran, run, out)
			}
		})
	}
}

// A run tests files, not a commit: what passed before the commit counts for
// it, and not for a commit that changes a name or a mode.
func TestRunBeforeTheCommitCounts(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		change []string
		ran    string
	}{
		"the same files": {[]string{"commit", "--quiet", "--allow-empty", "--message", "Another"}, ""},
		"one file less":  {[]string{"rm", "--quiet", ".gitignore"}, "check e2e"},
		"another name":   {[]string{"mv", ".gitignore", "ignored"}, "check e2e"},
		"another mode":   {[]string{"update-index", "--chmod=-x", ".gitignore"}, "check e2e"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := newDesk(t)
			for _, run := range []string{"check", "e2e"} {
				d.passed(run, d.files, fmt.Sprint(now-60), "")
			}
			d.write(filepath.Join(d.tree, ".git/info/exclude"), ".lab\n")
			d.git(test.change...)
			if test.ran != "" {
				d.git("commit", "--quiet", "--message", "Another")
				d.git("reset", "--quiet", "--hard")
			}
			d.git("push", "--quiet", "origin", "main")
			if out, ran, ok := d.release(); !ok || ran != test.ran {
				t.Errorf("released %v after the runs %q, want %q:\n%s", ok, ran, test.ran, out)
			}
		})
	}
}

// An end-to-end run that updated from another release than the newest did not
// show that the newest one's kiosks can take this release.
func TestEndToEndRunCountsForTheNewestReleaseOnly(t *testing.T) {
	t.Parallel()
	for previous, want := range map[string]string{"v0.9.0": "", "v0.8.0": "e2e", "": "e2e"} {
		d := newDesk(t)
		d.git("tag", "v0.8.0")
		d.git("tag", "v0.9.0")
		d.passed("check", d.files, fmt.Sprint(now-60), "")
		d.passed("e2e", d.files, fmt.Sprint(now-60), previous)
		if out, ran, ok := d.release(); !ok || ran != want {
			t.Errorf("updated from %q: released %v after the runs %q, want %q:\n%s", previous, ok, ran, want, out)
		}
	}
}

// The release is assessed with what its own end-to-end run listed, whatever
// a later run of other files left, and says which runs it stands on.
func TestReleaseIsAssessedWithItsOwnRun(t *testing.T) {
	t.Parallel()
	d := newDesk(t)
	d.write(filepath.Join(d.tree, ".lab/kiosk.txt"), "of other files")
	d.passed("e2e", fmt.Sprintf("%040d", 1), fmt.Sprint(now-10), "")
	d.passed("e2e", d.files, fmt.Sprint(now-90), "")
	d.passed("e2e", d.files, fmt.Sprint(now-60), "")
	out, ran, ok := d.release()
	if listed := fmt.Sprint("listed at ", now-60); !ok || ran != "check" || d.left("listed") != listed {
		t.Errorf("released %v after the runs %q with the list %q, want the check alone and %q:\n%s", ok, ran, d.left("listed"), listed, out)
	}
	head := strings.TrimSpace(d.git("rev-parse", "HEAD"))
	body, err := os.ReadFile(filepath.Join(d.tree, ".lab/evidence", fmt.Sprintf("release-%s-%d", head, now), "release.txt"))
	if want := fmt.Sprintf("release v1.0.0\ncommit %s\nruns check-%s-%d e2e-%s-%d\n", head, d.files, now, d.files, now-60); err != nil || string(body) != want {
		t.Errorf("the release's record is %q, error %v, want %q", body, err, want)
	}
}

// An advisory, or a scan that could not run, gates nothing.
func TestReleaseGoesOnWithoutAScan(t *testing.T) {
	t.Parallel()
	d := newDesk(t)
	d.write(filepath.Join(d.stand, "unscanned"), "")
	out, _, ok := d.release()
	if !ok || !strings.Contains(out, "could not be made") || d.left("changed") != made {
		t.Errorf("released %v, changed %q, want the release, the failure told, and the page without a file:\n%s", ok, d.left("changed"), out)
	}
	if notes := d.notes(); !strings.Contains(notes, "### Security assessment\n\n**Not scanned.**") || !strings.Contains(notes, "assessment incomplete") || strings.Contains(notes, "Release assets") {
		t.Errorf("the page does not say that nothing was scanned, or lists files it does not have:\n%s", notes)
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
