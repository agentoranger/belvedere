package system

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The rules of the update script, deploy/update/visitor-update, tested on its
// own functions. The end-to-end run (scripts/lab/e2e) tests it on a kiosk.

// shell runs commands after functions of the update script, taken from it by
// name, and returns what they print. The names of files can be replaced.
func shell(t *testing.T, names []string, commands string, replace ...string) (string, error) {
	t.Helper()
	script, err := os.ReadFile("../../deploy/update/visitor-update")
	if err != nil {
		t.Fatal(err)
	}
	text := ""
	for _, name := range names {
		found := regexp.MustCompile(`(?ms)^` + name + `\(\) \{\n.*?^\}\n`).FindString(string(script))
		if found == "" {
			t.Fatalf("deploy/update/visitor-update has no function %s", name)
		}
		text += found
	}
	out, err := exec.CommandContext(t.Context(), "sh", "-euc", strings.NewReplacer(replace...).Replace(text)+commands).CombinedOutput()
	return string(out), err
}

// A program built for a processor level does not start on one below it, so
// the level counts only the features that every processor has. Features that
// cannot be read are not those of the lowest level.
func TestUpdateScriptReadsTheProcessorLevel(t *testing.T) {
	t.Parallel()
	const (
		first  = "fpu de pse tsc msr cx8 sep cmov mmx fxsr sse sse2 syscall nx lm"
		second = first + " pni ssse3 cx16 sse4_1 sse4_2 popcnt lahf_lm"
		third  = second + " movbe xsave avx f16c abm bmi1 avx2 bmi2 fma"
		fourth = third + " avx512f avx512dq avx512cd avx512bw avx512vl avx512_vnni"
	)
	without := func(flags, one string) string { return strings.Replace(flags+" ", " "+one+" ", " ", 1) }
	for want, processors := range map[string][][]string{
		"v1": {{first}, {fourth, without(fourth, "cx16")}, {without(fourth, "sse4_2")}},
		"v2": {{second}, {fourth, second}, {without(fourth, "abm"), fourth}, {without(third, "xsave")}},
		"v3": {{third}, {fourth, fourth, third}, {without(fourth, "avx512vl")}, {without(fourth, "avx512f"), without(fourth, "avx512bw")}},
		"v4": {{fourth}, {fourth, fourth}},
		"":   {{}},
	} {
		for _, flags := range processors {
			text := ""
			for i, line := range flags {
				text += fmt.Sprintf("processor\t: %d\nmodel name\t: Example avx512f\nflags\t\t: %s\nvmx flags\t: avx512vl\n\n", i, line)
			}
			file := filepath.Join(t.TempDir(), "cpuinfo")
			if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
			got, err := shell(t, []string{"processor_level"}, "uname() { echo x86_64; }\nprocessor_level", "/proc/cpuinfo", file)
			if strings.TrimSpace(got) != want || (err == nil) != (want != "") {
				t.Errorf("processor_level for %q: %q, error %v; want %q", flags, got, err, want)
			}
		}
	}
	if got, err := shell(t, []string{"processor_level"}, "uname() { echo aarch64; }\nprocessor_level", "/proc/cpuinfo", "/nowhere"); got != "" || err != nil {
		t.Errorf("processor_level on another architecture: %q, error %v; want nothing", got, err)
	}
}

// Whether a build starts on this processor is read from its name.
func TestUpdateScriptComparesBuildsWithTheProcessor(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		level, build string
		above        bool
	}{
		{"v2", "v0.31.0-0123456789ab-go1.27.5+v3_01234567", true},
		{"v3", "v2.11.9-go1.27.5+v4_01234567", true},
		{"v3", "v2.11.9-go1.27.5+v3_01234567", false},
		{"v4", "v2.11.9-go1.27.5+v1_01234567", false},
		{"v1", "alpine", false},
		{"unknown", "v2.11.9-go1.27.5+v4_01234567", false},
		{"", "v2.11.9-go1.27.5_01234567", false},
	} {
		if got, err := shell(t, []string{"above"}, "level="+c.level+"\nif above caddy "+c.build+"; then echo above; fi"); (got == "above\n") != c.above || err != nil {
			t.Errorf("above, on level %q for %s: %q, error %v; want above: %v", c.level, c.build, got, err, c.above)
		}
	}
}

// Notes hold names of any length. The console gets them in lines that fit,
// the outcome as one.
func TestUpdateScriptFoldsLongNotes(t *testing.T) {
	t.Parallel()
	const said = "Held back: example.com/a/module/with-a-long-name/v2 v2.27.4 (newest v2.28.0)"
	scratch := t.TempDir()
	out, err := shell(t, []string{"say", "note"}, "scratch="+scratch+"\nnote '"+said+"'")
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	joined := ""
	for line := range strings.Lines(out) {
		text := strings.TrimSuffix(line, "\n")[len(time.DateTime)+1:]
		if len(text) > 60 {
			t.Errorf("a line of %d characters, more than 60: %s", len(text), text)
		}
		joined += text
	}
	if notes, err := os.ReadFile(filepath.Join(scratch, "notes")); joined != said || string(notes) != said+"\n" || err != nil {
		t.Errorf("the console got %q and the outcome %q, error %v; want %q", out, notes, err, said)
	}
}

// The page takes the last line for the end of the run and is not renewed after
// it, so the outcome is there by then.
func TestUpdateScriptWritesTheOutcomeBeforeItsLastLine(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	out, err := shell(t, []string{"finish"}, "state="+folder+" scratch="+folder+"/scratch kind=Update step= failed= check=\n"+`
plain() { cat; }
say() { echo "$*, and the outcome is: $(sed -n 2p "$state/status")"; }
mkdir "$scratch"
echo 'New note.' >"$scratch/notes"
printf '2026-12-10 02:11:40 -0500\nOld note.\n' >"$state/status"
: >"$state/log"
finish
`, "/var/log/visitor-update.log", folder+"/runs")
	if want := "Update completed, and the outcome is: New note.\n"; out != want || err != nil {
		t.Errorf("the end of a run: %q, error %v; want %q", out, err, want)
	}
}

// kiosk stands for one, in the folder that the commands start in, to the
// functions of the update script that its parts share.
const kiosk = `
home=$PWD/home work=$PWD/home/work state=$PWD scratch=$PWD level=v3 check= offline=
go() { echo go1.27.5; }
apk() { :; }
nproc() { echo 2; }
say() { echo "$*"; }
note() { echo "$*"; }
begin() { echo "$*"; }
empty() { rm -rf "$work"; }
unprivileged() { sh -c "$1"; }
mkdir -p lib/visitor lib/caddy
`

// onKiosk runs commands after functions of the update script on a kiosk, and
// returns what they print. The script's other paths are left as they are.
func onKiosk(t *testing.T, names []string, commands string) string {
	t.Helper()
	folder := t.TempDir()
	out, err := shell(t, names, "cd "+folder+"\n"+kiosk+commands, "/usr/local/lib/", folder+"/lib/", "/usr/local/bin/caddy", folder+"/program",
		"/usr/local/bin/visitor", "root_job", "/usr/sbin/caddy", folder+"/stock", "/etc/init.d/caddy", folder+"/service", "/etc/conf.d/caddy", folder+"/options", "rc-service", "rc_service")
	if err != nil {
		t.Errorf("%v: %s", err, out)
	}
	return out
}

// The service's version is the highest release on main that has not failed
// here: a tag of another form is none, and v0.10 is higher than v0.9. The
// Updates page also learns of the one that failed.
func TestUpdateScriptSelectsTheRelease(t *testing.T) {
	t.Parallel()
	got := onKiosk(t, []string{"part", "about", "failed_before", "service"}, `
repo=repo step=
begin() { step=$1; }
stopped() { echo "Failed step: $step."; }
clean() { :; }
prepare() { compiler=go settings=; }
fetch_repository() { :; }
git() { case $3 in tag) printf '%s\n' $on_main ;; *) echo 0123456789ab ;; esac; }
renew() { echo "renew $title for ${running:-none}, newest $newest"; }
run() { alert= broken=; part visitor service; echo "alert: ${alert:-none}"; }
echo 'v0.11.0 go1.27.5+v3_aa It does not start.' >failed
on_main='v0.9.0 v0.10.0 v0.10.0-rc.1 v1 nightly'
run
mkdir lib/visitor/v0.10.0-0a1b
ln -s v0.10.0-0a1b lib/visitor/current
on_main='v0.9.0 v0.10.0 v0.11.0'
run
on_main=
run
rm lib/visitor/current
run
`)
	if want := `Installed: none
renew Belvedere v0.10.0 for none, newest v0.10.0
alert: none
Installed: v0.10.0-0a1b
Belvedere v0.11.0 failed previously and is skipped. It does not start.
renew Belvedere v0.10.0 for v0.10.0-0a1b, newest v0.11.0
alert: 1
Installed: v0.10.0-0a1b
renew Belvedere v0.10.0 for v0.10.0-0a1b, newest v0.10.0
alert: none
Installed: none
No release found in the repository.
Failed step: Selecting the release.
alert: 1
`; got != want {
		t.Errorf("the releases selected are\n%swant\n%s", got, want)
	}
}

// A build that failed is not tried again, a version only once it failed with
// its own modules or an operator holds it back. Another version of Go or
// another processor level can change that, for a check as well: what it
// reports is what a run would build.
func TestUpdateScriptRemembersWhatFailed(t *testing.T) {
	t.Parallel()
	got := onKiosk(t, []string{"about", "prepare", "give_up", "failed_before"}, `
about visitor
tell() { if failed_before "$@"; then echo "$*: ${cause:-failed}"; else echo "$*: untried"; fi; }
version=v1.2.0
tell v1.2.0
give_up go1.27.5+v3_aa 'It does
  not start.' modules
tell v1.2.0
tell v1.2.0 go1.27.5+v3_aa
tell v1.2.0 go1.27.5+v3_bb
give_up go1.27.5+v3_bb 'It failed its health check.' ''
tell v1.2.0
printf '%s\n' v1.3.0 'v1.4.0 go1.27.5+v3_cc' 'v1.5.0 go1.27.5+v3_dd source' >>"$record"
tell v1.3.0
tell v1.4.0
tell v1.5.0
tell v1.5.0 go1.27.5+v3_dd
tell v1.2
check=1 level=v4
prepare
cat "$record"
`)
	if want := `v1.2.0: untried
v1.2.0: untried
v1.2.0 go1.27.5+v3_aa: It does not start.
v1.2.0 go1.27.5+v3_bb: untried
v1.2.0: It failed its health check.
v1.3.0: failed
v1.4.0: failed
v1.5.0: untried
v1.5.0 go1.27.5+v3_dd: failed
v1.2: untried
v1.3.0
`; got != want {
		t.Errorf("the record answers\n%swant\n%s", got, want)
	}
}

// Of a build's modules, those are kept that the same build needs again. One
// that was damaged is fetched again. What a fetch brought before it was cut
// off is at hand until one is complete, but not in a run without network, and
// it does not count as whole: something is still to be fetched.
func TestUpdateScriptKeepsModules(t *testing.T) {
	t.Parallel()
	got := onKiosk(t, []string{"about", "prepare", "keep", "clean"}, `
# arrives MODULE [FOLDER]: what the go command leaves of a module, and the
# folder where it unpacks one that it needs.
arrives() {
  mkdir -p "$work/mod/cache/download/$1/@v" "$work/mod/cache/download/sumdb" "$work/mod/${2:-$1@v1}"
  for file in v1.mod v1.zip v1.ziphash v2.zip3.tmp list; do
    echo "$1" >"$work/mod/cache/download/$1/@v/$file"
  done
  echo 1 >"$work/mod/cache/download/sumdb/tile"
}
tell() {
  prepare
  echo "$*:${whole:+ whole:}$(cd "$work/mod/cache/download" 2>/dev/null && find . -type f | LC_ALL=C sort | tr '\n' ' ' | sed 's|\./| |g; s|/@v/|@|g')"
}
about caddy
tell nothing kept
arrives needed
arrives other elsewhere
keep v1
mkdir "$builds/v1"
ln -s v1 "$builds/current"
about caddy
tell the next night
echo x >"$modules/v1/needed/@v/v1.zip"
tell one is damaged
arrives needed
keep v1
tell it was fetched again
arrives late elsewhere
arrived=some
check=1
clean
check=
tell a check left nothing
arrives late elsewhere
arrived=some
clean
tell the fetch was cut off
mv "$modules/fetched/digests" digests
: >"$modules/fetched/digests"
tell a power cut emptied its digests
mv digests "$modules/fetched/digests"
offline=1
tell without network
arrived=some
clean
offline=
about caddy
clean
tell nothing was fetched since
arrived=all
mkdir "$modules/v0"
clean
tell a fetch was complete
ls "$modules"
rm "$modules/v1/digests"
tell not kept to the end
offline=1
tell not kept to the end, without network
`)
	if want := `nothing kept:
the next night: whole: needed@v1.mod  needed@v1.zip  other@v1.mod 
one is damaged: needed@v1.mod  other@v1.mod 
it was fetched again: whole: needed@v1.mod  needed@v1.zip  other@v1.mod 
a check left nothing: whole: needed@v1.mod  needed@v1.zip  other@v1.mod 
the fetch was cut off: late@list  late@v1.mod  late@v1.zip  needed@v1.mod  needed@v1.zip  other@v1.mod 
a power cut emptied its digests: whole: needed@v1.mod  needed@v1.zip  other@v1.mod 
without network: whole: needed@v1.mod  needed@v1.zip  other@v1.mod 
nothing was fetched since: late@list  late@v1.mod  late@v1.zip  needed@v1.mod  needed@v1.zip  other@v1.mod 
a fetch was complete: whole: needed@v1.mod  needed@v1.zip  other@v1.mod 
v1
not kept to the end:
not kept to the end, without network: needed@v1.mod  needed@v1.zip  other@v1.mod 
`; got != want {
		t.Errorf("the modules at hand are\n%swant\n%s", got, want)
	}
}

// A web server that fails its first start gives way to Alpine's, unless FIPS
// mode is required, which that one cannot serve in: then nothing serves, and
// what failed cannot start again.
func TestUpdateScriptRollsBackTheFirstWebServer(t *testing.T) {
	t.Parallel()
	for options, required := range map[string]bool{
		"": false, "caddy_fips=on\n  caddy_fips=\"off\" # while testing\n": false,
		"caddy_fips=on\n": true, "caddy_fips=off\ncaddy_fips='on' # required\n": true, "caddy_fips=only\n": true,
	} {
		for _, before := range []string{"", "alpine"} {
			got := onKiosk(t, []string{"about", "title_of", "give_up", "switch", "adopt", "start"}, `
printf '%s' '`+strings.ReplaceAll(options, "'", `'"'"'`)+`' >options
echo stock | tee stock >service
chmod +x stock
about caddy
mkdir "$builds/v1-go"
if [ -n "`+before+`" ]; then
  mkdir "$builds/alpine"
  ln -s alpine "$builds/current"
  running=alpine
fi
name=v1-go version=v1 with=go title='Caddy v1' mark=modules
restart() { :; }
works() { reason='No answer.'; [ "$1" = alpine ]; }
rc_service() { echo "[$*]"; }
start
echo "passed: ${passed:-no}, in use: $(readlink "$builds/current" || echo nothing), kept:" $(ls "$builds") $(ls pending* 2>/dev/null)
cat "$record"
`)
			want := "Starting Caddy v1\nCaddy v1 with newer modules failed its health check.\n"
			if required {
				want += "No earlier build to restore.\n[caddy stop]\npassed: no, in use: nothing, kept:" + strings.TrimSuffix(" "+before, " ") + "\n"
			} else {
				want += "Rolling back to Alpine's Caddy\nRolled back to Alpine's Caddy.\nCaddy v1 (go) is marked as failed.\npassed: no, in use: alpine, kept: alpine current\n"
			}
			if want += "v1 go modules No answer.\n"; got != want {
				t.Errorf("with the options %q and %q in use, a failed start printed\n%swant\n%s", options, before, got, want)
			}
		}
	}
}

// Alpine's web server goes once two builds were made here, and stays while
// its package cannot be removed.
func TestUpdateScriptRemovesAlpinesWebServer(t *testing.T) {
	t.Parallel()
	got := onKiosk(t, []string{"about", "release_alpine"}, `
about caddy
mkdir "$builds/alpine"
apk() { echo "apk $1"; [ "$1" != "$failing" ]; }
for running in alpine v2.11.9-go1.27.5+v3_01234567; do
  for failing in info add del ''; do
    release_alpine
    ls "$builds"
  done
done
`)
	if want := `alpine
alpine
alpine
alpine
apk info
alpine
apk info
apk add
Alpine's Caddy package could not be removed.
alpine
apk info
apk add
apk del
Alpine's Caddy package could not be removed.
alpine
apk info
apk add
apk del
`; got != want {
		t.Errorf("after each verdict:\n%swant\n%s", got, want)
	}
}

// A release from before the web server was built here brings no service script
// for one. It is installed all the same, and Alpine's web server stays.
func TestUpdateScriptInstallsAReleaseWithoutAWebServer(t *testing.T) {
	t.Parallel()
	got := onKiosk(t, []string{"about", "ours", "install_visitor", "web_server"}, `
git() { case $4 in *:deploy/openrc/caddy) echo "fatal: no $4" >&2; return 128 ;; *) echo : ;; esac; }
served() { return 1; }
unsettled() { return 1; }
about visitor
repo=repo commit=0123456789ab name=v0.30.0-0123456789ab-go title=v0.30.0 refused=
mkdir "$builds/$name"
ln -s "$name" "$builds/current"
install_visitor
echo "refused: ${refused:-no}"
about caddy
web_server
echo 'The web server stays.'
`)
	if want := "refused: no\nThe web server stays.\n"; got != want {
		t.Errorf("installing it prints\n%swant\n%s", got, want)
	}
}

// A build of the web server that is not the version it was made for, or that
// the root job's rules find wanting, is refused before it is started.
func TestUpdateScriptJudgesAWebServerBeforeItStarts(t *testing.T) {
	t.Parallel()
	got := onKiosk(t, []string{"about", "install_caddy"}, `
about caddy
script=script name=v2.12.0-go title='Caddy v2.12.0'
: >script
mkdir "$builds/$name"
echo 'github.com/caddyserver/caddy/v2 v2.12.0 h1:abc=' >"$builds/$name/inputs"
take() { echo "$*"; }
as_caddy() { reason=$says; }
verify() { reason=$verdict; [ -z "$verdict" ]; }
judge() { says=$1 verdict=$2 refused=; install_caddy; echo "refused: ${refused:-no}"; }
judge 'v2.12.0 h1:abc=' ''
judge 'v2.12.0 h1:def=' ''
judge 'v2.12.0' ''
judge 'v2.12.0 h1:abc=' 'It has no validated module.'
ls "$builds/$name"
`)
	if want := `src/main.go 0644
src/held 0644
refused: no
src/main.go 0644
src/held 0644
refused: The program does not report the version of Caddy v2.12.0.
src/main.go 0644
src/held 0644
refused: The program does not report the version of Caddy v2.12.0.
src/main.go 0644
src/held 0644
refused: It has no validated module.
caddy.initd
inputs
`; got != want {
		t.Errorf("the verdicts are\n%swant\n%s", got, want)
	}
}

// night is a run's part for the web server, on a kiosk whose web server is
// Caddy v2.11.9. The name of a build ends in one word for its modules: the
// choice that found them, or `old`, which are those of the build in use.
// Every build has the module example.com/m, the one in use v1 of it. That one
// also has example.com/held, whose newest release Caddy does not compile with.
const night = `
# fails WHAT: whether the night's failures name it: a choice and the step at
# which it fails, or a build and its health.
fails() { case " $failing " in *" $1 "*) ;; *) return 1 ;; esac; }
say() { :; }
begin() { step=$1; }
stopped() { echo "Failed step: $step."; }
date() { echo 0; }
df() { printf '\n- - - %s\n' "$space"; }
clean() { [ "$arrived" != some ] || echo 'What arrived is kept.'; }
keep() { :; }
take() { :; }
restart() { :; }
served() { :; }
release_alpine() { :; }
rc_service() { ! fails 'in use:config'; }
unsettled() { fails unconfirmed; }
asked() {
  ! fails unanswered || { echo 'go: no answer from http://reader:Quillfeather@127.0.0.1:9' >"$scratch/fetched"; return 1; }
  if fails newer; then newest=v3; else newest=-; fi
  printf '%s\n' "example.com/m v1 $newest - - -" 'example.com/held v1 v2 held - -' >"$scratch/modules"
  ! fails newer
}
unchanged() { asked; }
works() { reason='No answer.'; ! fails "$1:health"; }
resolve() {
  step="Modules: $1"
  case $1 in
  kept) made=old at=v1 ;;
  own) made=$own at=v0 ;;
  compatible) if fails "$1:none"; then made=old at=v1; else made=$1 at=v2; fi ;;
  *) made=$1 at=v3 ;;
  esac
  with=$(echo "$recipe" | sed -n '1s/^go-//p')_$made
  name=$version-$with
  printf '%s\n' "$recipe" "example.com/m $at h1:$made" >"$scratch/inputs"
  ! fails "$1:fetch" || return 1
  ! fails "$1:search" || return 3
}
compile() {
  ! fails "$choice:memory" || return 1
  ! fails "$choice:compile" || { echo 'x.go:1:2: undefined: y' >>log; return 1; }
}
install_caddy() { ! fails "$choice:judge" || { refused='It was refused.'; reason=$refused; }; }
renewal() { title="Caddy $version"; renew; }
# The service, its answers to the run, and what Go says of Caddy's releases.
curl() { ! fails service; }
root_job() { ! fails module || { echo 'visitor system: this Go carries none'; return 1; }; }
builder() { printf '%s\n' "$releases"; }
# night VERSION [FAILURE...]: one run for that release, and what it leaves.
night() {
  version=$1 alert= broken= step=
  shift
  failing=$*
  part caddy "$does"
  echo "in use: $(readlink lib/caddy/current)${alert:+, alert}"
  cat failed.caddy 2>/dev/null || true
}
space=2200 recipe='go-1.27' own=own does=renewal whole=1
mkdir lib/visitor/v1.2.0
ln -s v1.2.0 lib/visitor/current
: >log
echo : >lib/visitor/current/caddy.initd
mkdir lib/caddy/v2.11.9-1.27_old
printf '%s\n' "$recipe" 'example.com/m v1 h1:old' 'example.com/held v1 h1:old' >lib/caddy/v2.11.9-1.27_old/inputs
ln -s v2.11.9-1.27_old lib/caddy/current
`

// A run builds with the newest modules and, if that fails, goes on to the
// next that can do better than what is in use. What failed is recorded, so
// that the next run does not try it again, unless something else than the
// build was the cause. An alert says that the newest code does not serve.
func TestUpdateScriptGoesOnToTheNextModules(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ when, nights, want string }{
		{"a newer release", `night v2.12.0
night v2.12.0`, `Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 is running.
in use: v2.12.0-1.27_newest
No newer web server. Caddy v2.12.0 is running.
in use: v2.12.0-1.27_newest
`},
		{"it does not compile with the newest modules", `night v2.12.0 newest:compile`, `Caddy v2.12.0 does not build with the newest modules.
Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 is running.
in use: v2.12.0-1.27_compatible
`},
		{"no newer modules compile", `night v2.12.0 newest:compile compatible:search`, `Caddy v2.12.0 does not build with the newest modules.
Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 is running.
in use: v2.12.0-1.27_own, alert
v2.12.0 1.27_newest source It does not compile.
`},
		{"the search for modules that compile is cut off", `night v2.12.0 newest:compile compatible:fetch`, `Caddy v2.12.0 does not build with the newest modules.
Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 is running.
What arrived is kept.
in use: v2.12.0-1.27_own, alert
`},
		{"the newest modules stop a newer release", `night v2.12.0 v2.12.0-1.27_newest:health`, `Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 with newer modules failed its health check.
Rolled back to Caddy v2.11.9.
Caddy v2.12.0 (1.27_newest) is marked as failed.
Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 is running.
in use: v2.12.0-1.27_own, alert
v2.12.0 1.27_newest modules No answer.
`},
		{"the newest modules are the release's own", `own=newest
night v2.12.0 v2.12.0-1.27_newest:health`, `Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 with newer modules failed its health check.
Rolled back to Caddy v2.11.9.
Caddy v2.12.0 (1.27_newest) is marked as failed.
Caddy v2.12.0 (1.27_newest) failed before: skipped. No answer.
Failed step: Starting Caddy v2.12.0.
in use: v2.11.9-1.27_old, alert
v2.12.0 1.27_newest No answer.
`},
		{"newer modules stop the release in use", `night v2.11.9 newer v2.11.9-1.27_newest:health
night v2.11.9 newer`, `Built Caddy v2.11.9 in 0 seconds (module example.com/m v1 -> v3).
Caddy v2.11.9 with newer modules failed its health check.
Rolled back to Caddy v2.11.9.
Caddy v2.11.9 (1.27_newest) is marked as failed.
Failed step: Starting Caddy v2.11.9.
in use: v2.11.9-1.27_old, alert
v2.11.9 1.27_newest modules No answer.
Caddy v2.11.9 (1.27_newest) failed before: skipped. No answer.
No newer web server. Caddy v2.11.9 is running.
in use: v2.11.9-1.27_old, alert
v2.11.9 1.27_newest modules No answer.
`},
		{"an operator went back to the build before, and holds back the newer one", `ln -sfn v2.11.9-1.27_old/ lib/caddy/current.new && mv -Tf lib/caddy/current.new lib/caddy/current
echo 'v2.11.9 1.27_newest' >failed.caddy
night v2.11.9 newer`, `Caddy v2.11.9 (1.27_newest) failed before: skipped.
No newer web server. Caddy v2.11.9 is running.
in use: v2.11.9-1.27_old/, alert
v2.11.9 1.27_newest
`},
		{"another Go, and newer modules that cannot be fetched", `recipe='go-1.28'
night v2.11.9 newest:fetch`, `The newest modules of Caddy could not be fetched.
Built Caddy v2.11.9 in 0 seconds (Go 1.27 -> 1.28).
Caddy v2.11.9 is running.
in use: v2.11.9-1.28_old, alert
`},
		{"the compiler is ended", `night v2.12.0 newest:memory`, `The build of Caddy v2.12.0 stopped: check memory and disk space.
Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 is running.
in use: v2.12.0-1.27_own, alert
`},
		{"the disk is full", `space=2199
night v2.12.0`, `Caddy v2.12.0 needs 2200 MB of disk space: 2199 MB free.
Failed step: Preparing the build.
in use: v2.11.9-1.27_old, alert
`},
		{"the build is refused", `night v2.12.0 newest:judge`, `Built Caddy v2.12.0 in 0 seconds.
It was refused.
Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 is running.
in use: v2.12.0-1.27_own, alert
v2.12.0 1.27_newest modules It was refused.
`},
		{"any build would be refused", `night v2.12.0 newest:judge 'in use:config'`, `Built Caddy v2.12.0 in 0 seconds.
It was refused.
The web server in use rejects its configuration, too.
Failed step: Installing Caddy v2.12.0.
in use: v2.11.9-1.27_old, alert
`},
		{"no build works", `night v2.12.0 v2.12.0-1.27_newest:health v2.11.9-1.27_old:health
night v2.11.9 v2.11.9-1.27_old:health`, `Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 with newer modules failed its health check.
Caddy v2.11.9 also failed its health check.
Failed step: Rolling back to Caddy v2.11.9.
in use: v2.11.9-1.27_old, alert
Caddy v2.11.9 failed its health check.
Failed step: Checking the web server.
in use: v2.11.9-1.27_old, alert
`},
		{"a web server change is unconfirmed", `does=web_server
night v2.12.0 unconfirmed`, `A web server change is unconfirmed: the web server stays.
in use: v2.11.9-1.27_old, alert
`},
		{"the service does not answer", `does=web_server
night '' service`, `The service does not answer, so no web server is tested.
Failed step: Selecting the web server.
in use: v2.11.9-1.27_old, alert
`},
		{"no module is validated", `does=web_server releases=v2.12.0
prepare() { :; }
night '' module`, `Failed to select the FIPS module: this Go carries none.
Failed step: Selecting the FIPS module.
in use: v2.11.9-1.27_old, alert
`},
		{"the newest release needs a newer Go", `does=web_server releases='v2.13.0 needs a newer Go and is skipped.
v2.12.0'
prepare() { compiler=$recipe settings=; }
night ''`, `v2.13.0 needs a newer Go and is skipped.
Built Caddy v2.12.0 in 0 seconds.
Caddy v2.12.0 is running.
in use: v2.12.0-1.27_newest, alert
`},
		{"the processor cannot be read", `level=unknown does=selecting
selecting() { begin 'Selecting the web server'; prepare; }
night v2.12.0`, `The features of the processor could not be read.
Failed step: Selecting the web server.
in use: v2.11.9-1.27_old, alert
`},
	} {
		got := onKiosk(t, []string{"part", "about", "title_of", "give_up", "failed_before", "switch", "start",
			"passed_over", "renew", "look_again", "differs", "announce", "held_back", "web_server", "prepare"}, night+c.nights)
		if got != c.want {
			t.Errorf("%s: the runs report\n%swant\n%s", c.when, got, c.want)
		}
	}
}

// The output names what an update builds and why, once that is certain and
// before the minutes that it takes: a newer Caddy, or the same one again for a
// newer module, for example. When a search then finds another module than the
// newest, the output says that, too. A check says what an update would build,
// but promises nothing of Caddy's newer modules, which it does not try. The
// Updates page gets its list again when a build has started, and when a
// search found out what is held back.
func TestUpdateScriptSaysWhatItBuildsAndWhy(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ when, nights, want string }{
		{"a run without anything newer", "night v2.11.9", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Checking the web server
No newer web server. Caddy v2.11.9 is running.
`},
		{"a check without anything newer", "check=1\nnight v2.11.9", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Checking the web server
No newer web server. Caddy v2.11.9 is running.
`},
		{"a run with a newer module", "night v2.11.9 newer", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Module: example.com/m v1 -> v3
Preparing the build
Rebuild: Caddy v2.11.9 (module example.com/m v1 -> v3).
Building Caddy v2.11.9
Build: v2.11.9-1.27_newest
Built Caddy v2.11.9 in 0 seconds (module example.com/m v1 -> v3).
Installing Caddy v2.11.9
Starting Caddy v2.11.9
Caddy v2.11.9 is running.
The list of v2.11.9-1.27_newest.
`},
		{"a check with a newer module", "check=1\nnight v2.11.9 newer", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Module: example.com/m v1 -> v3
Newer modules available: Caddy v2.11.9 (module example.com/m v1 -> v3).
`},
		{"a run and a check after newer modules failed", "night v2.11.9 newer v2.11.9-1.27_newest:health >/dev/null\nnight v2.11.9 newer\ncheck=1\nnight v2.11.9 newer", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Module: example.com/m v1 -> v3
Preparing the build
Caddy v2.11.9 (1.27_newest) failed before: skipped. No answer.
Checking the web server
No newer web server. Caddy v2.11.9 is running.
Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Module: example.com/m v1 -> v3
Newer modules available: Caddy v2.11.9 (module example.com/m v1 -> v3).
`},
		{"a run with a newer release", "night v2.12.0 newer", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Module: example.com/m v1 -> v3
Preparing the build
Update: Caddy v2.12.0.
Building Caddy v2.12.0
Build: v2.12.0-1.27_newest
Built Caddy v2.12.0 in 0 seconds.
Installing Caddy v2.12.0
Starting Caddy v2.12.0
Caddy v2.12.0 is running.
The list of v2.12.0-1.27_newest.
`},
		{"a check of a newer release", "check=1\nnight v2.12.0 newer", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Module: example.com/m v1 -> v3
Update available: Caddy v2.12.0.
Select Update now to install it.
`},
		{"a check for another Go and level", "check=1 recipe='go-1.28\nCGO_ENABLED=0 GOAMD64=v4'\nnight v2.11.9", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Rebuild available: Caddy v2.11.9 (Go 1.27 -> 1.28, processor level v3 -> v4).
Select Update now to install it.
`},
		{"a check whose question gets no answer", "check=1\nnight v2.11.9 unanswered", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
go: no answer from http://127.0.0.1:9
Failed step: Checking for newer modules of Caddy.
`},
		{"a check of a newer release whose question gets no answer", "check=1\nnight v2.12.0 unanswered", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Update available: Caddy v2.12.0.
Select Update now to install it.
`},
		{"a run whose question gets no answer", "night v2.11.9 unanswered newest:fetch", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Preparing the build
The newest modules of Caddy could not be fetched.
Checking the web server
No newer web server. Caddy v2.11.9 is running.
`},
		{"a search that finds an older module than the newest", "night v2.11.9 newer newest:compile", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Module: example.com/m v1 -> v3
Preparing the build
Rebuild: Caddy v2.11.9 (module example.com/m v1 -> v3).
Building Caddy v2.11.9
Build: v2.11.9-1.27_newest
Caddy v2.11.9 does not build with the newest modules.
Module: example.com/m v1 -> v2
Rebuild: Caddy v2.11.9 (module example.com/m v1 -> v2).
Building Caddy v2.11.9
Build: v2.11.9-1.27_compatible
Built Caddy v2.11.9 in 0 seconds (module example.com/m v1 -> v2).
Installing Caddy v2.11.9
Starting Caddy v2.11.9
Caddy v2.11.9 is running.
The list of v2.11.9-1.27_compatible.
`},
		{"a search that ends at the modules in use", "night v2.11.9 newer newest:compile compatible:none", `Checking for newer modules of Caddy
The list of v2.11.9-1.27_old.
Module: example.com/m v1 -> v3
Preparing the build
Rebuild: Caddy v2.11.9 (module example.com/m v1 -> v3).
Building Caddy v2.11.9
Build: v2.11.9-1.27_newest
Caddy v2.11.9 does not build with the newest modules.
What is held back is kept.
The list of v2.11.9-1.27_old.
Checking the web server
No newer web server. Caddy v2.11.9 is running.
`},
		{"the first build", "rm lib/caddy/current\nadopt() { :; }\nnight v2.11.9", `Preparing the build
Building Caddy v2.11.9
Build: v2.11.9-1.27_newest
Built Caddy v2.11.9 in 0 seconds.
Installing Caddy v2.11.9
Starting Caddy v2.11.9
Caddy v2.11.9 is running.
The list of v2.11.9-1.27_newest.
`},
		{"a repair for an older processor", "offline=1 recipe='go-1.28\nCGO_ENABLED=0 GOAMD64=v1'\nnight v2.11.9 newer", `Preparing the build
Rebuild: Caddy v2.11.9 (Go 1.27 -> 1.28, processor level v3 -> v1).
Building Caddy v2.11.9
Build: v2.11.9-1.28_old
Built Caddy v2.11.9 in 0 seconds (Go 1.27 -> 1.28, processor level v3 -> v1).
Installing Caddy v2.11.9
Starting Caddy v2.11.9
Caddy v2.11.9 is running.
`},
		{"a check of a newer release of Belvedere, and a run", "check=1\nevening v1.3.0 newer\ncheck=\nevening v1.3.0 newer", `Checking for newer modules of Belvedere
The list of v1.2.0.
Preparing the build
Module: example.com/m v1 -> v3
Update available: Belvedere v1.3.0.
Select Update now to install it.
Checking for newer modules of Belvedere
The list of v1.2.0.
Preparing the build
Module: example.com/m v1 -> v3
Update: Belvedere v1.3.0.
Building Belvedere v1.3.0
Build: v1.3.0-1.27_newest
Built Belvedere v1.3.0 in 0 seconds.
Installing Belvedere v1.3.0
Starting Belvedere v1.3.0
Belvedere v1.3.0 is running.
The list of v1.3.0-1.27_newest.
`},
		{"a rebuild of Belvedere for another Go", "recipe='go-1.28\nCGO_ENABLED=0 GOAMD64=v3'\nevening v1.2.0", `Checking for newer modules of Belvedere
The list of v1.2.0.
Preparing the build
Module: example.com/m v1 -> v3
Rebuild: Belvedere v1.2.0 (Go 1.27 -> 1.28, module example.com/m v1 -> v3).
Building Belvedere v1.2.0
Build: v1.2.0-1.28_newest
Built Belvedere v1.2.0 in 0 seconds (Go 1.27 -> 1.28, module example.com/m v1 -> v3).
Installing Belvedere v1.2.0
Starting Belvedere v1.2.0
Belvedere v1.2.0 is running.
The list of v1.2.0-1.28_newest.
`},
	} {
		got := onKiosk(t, []string{"part", "about", "title_of", "give_up", "failed_before", "switch", "start",
			"passed_over", "renew", "complaint", "look_again", "differs", "announce", "held_back"}, night+`
begin() { step=$1; echo "$1"; }
say() { echo "$*"; }
take() { [ "$1" != src/held ] || echo 'What is held back is kept.'; }
unchanged() {
  case $step in 'Checking for newer modules of '*) ;; *) echo "The step is $step." ;; esac
  echo "The list of $(readlink "$builds/current")."
  asked
}
# What the service's build has besides.
repo=repo
git() { : >"$scratch/source.tar"; }
unprivileged() { :; }
install_visitor() { :; }
renewal() { title="$called $version"; renew; }
recipe='go-1.27
CGO_ENABLED=0 GOAMD64=v3'
for current in lib/visitor/current lib/caddy/current; do
  printf '%s\n' "$recipe" 'example.com/m v1 h1:old' 'example.com/held v1 h1:old' >$current/inputs
done
# night, evening VERSION [FAILURE...]: the web server's part of a run or
# check, and the service's, with the last line that a check can have.
night() { called=Caddy; one caddy "$@"; }
evening() { called=Belvedere; one visitor "$@"; }
one() {
  program=$1 version=$2
  shift 2
  failing=$*
  part "$program" renewal
  [ ! -e available ] || { rm available; echo 'Select Update now to install it.'; }
}
`+c.nights)
		if got != c.want {
			t.Errorf("%s: the output is\n%swant\n%s", c.when, got, c.want)
		}
	}
}

// What a build is made of is compared with the build in use: each module by
// its version, and the rest by names that an administrator knows. A module
// that is gone, or another checksum of the same version, is no news, and a
// newer Caddy no module of its own.
func TestUpdateScriptComparesWhatBuildsAreMadeOf(t *testing.T) {
	t.Parallel()
	const inputs = `go-1.27.5-r0 x86_64
CGO_ENABLED=0 GOAMD64=v4 GOFIPS140=v1.26.0-cd900eea go build -tags=a,b -trimpath -o ../out/caddy .
caddy.initd 5e5e
example.com/one v1.0.0 h1:a=
github.com/caddyserver/caddy/v2 v2.11.9 h1:c=
github.com/example/two v1.0.0 h1:b=
`
	for _, c := range []struct{ old, new, want string }{
		{"example.com/one", "example.com/one", "\n"},
		{"go-1.27.5-r0", "go-1.27.5-r1", "Go 1.27.5-r0 -> 1.27.5-r1\n"},
		{"GOAMD64=v4", "GOAMD64=v3", "processor level v4 -> v3\n"},
		{"GOFIPS140=v1.26.0-cd900eea", "GOFIPS140=v1.27.0-0a0a0a0a", "FIPS module v1.26.0-cd900eea -> v1.27.0-0a0a0a0a\n"},
		{"-tags=a,b", "-tags=a", "build settings\n"},
		{"5e5e", "7f7f", "service script\n"},
		{"two v1.0.0 h1:b=", "two v1.1.0 h1:c=", "Module: example/two v1.0.0 -> v1.1.0\nmodule example/two v1.0.0 -> v1.1.0\n"},
		{"example.com/one", "example.com/new v1.0.0 h1:d=\nexample.com/one", "Module: example.com/new v1.0.0\nmodule example.com/new v1.0.0\n"},
		{" v1.0.0", " v1.0.1", "Module: example.com/one v1.0.0 -> v1.0.1\nModule: example/two v1.0.0 -> v1.0.1\n2 modules\n"},
		{"example.com/one v1.0.0 h1:a=\n", "", "\n"},
		{"h1:a=", "h1:d=", "\n"},
		{"two v1.0.0 h1:b=", "two retracted h1:", "Module: example/two v1.0.0 withdrawn by its author\nmodule example/two v1.0.0 withdrawn by its author\n"},
		{"caddy/v2 v2.11.9", "caddy/v2 v2.12.0", "\n"},
	} {
		got := onKiosk(t, []string{"about", "differs"}, `
ln -s v2.11.9-go lib/caddy/current
mkdir lib/caddy/v2.11.9-go
printf '%s' '`+inputs+`' >lib/caddy/v2.11.9-go/inputs
printf '%s' '`+strings.ReplaceAll(inputs, c.old, c.new)+`' >offered
: >named
about caddy
version=v2.11.9
differs offered
echo "$because"
first=$because
differs offered
[ "$because" = "$first" ] || echo "The second time: $because"
version=v2.12.0
differs offered
[ -z "$because" ] || echo "For a newer Caddy: $because"
`)
		if got != c.want {
			t.Errorf("%q in place of %q: the output is\n%swant\n%s", c.new, c.old, got, c.want)
		}
	}
}

// The Updates page reads what is newer than a build's modules in a list that
// each question to the module proxy replaces, unless it got no answer. What
// is in it cannot reach a terminal as a control character. The service's has
// a line for Belvedere itself, which no module proxy is asked for.
func TestUpdateScriptListsWhatIsNewer(t *testing.T) {
	t.Parallel()
	got := onKiosk(t, []string{"about", "plain", "unchanged"}, `
scratch=$PWD/scratch newest=v0.34.0
mkdir scratch
ln -s v0.33.0-0a1b-go lib/visitor/current
ln -s v2.11.9-go lib/caddy/current
builder() { echo "$1" >>asked; printf "$answer"; return "$ended"; }
ask() {
  about "$1"
  answer=$2 ended=$3
  if unchanged; then echo 'Nothing is newer.'; else echo 'In doubt.'; fi
}
ask visitor 'example.com/one v1.0.0 v1.1.0 - https://example.com/one -\n' 1
ask caddy 'example.com/two v1.0.0 - - - \033[31m-\n' 0
ask caddy '' 1
sed 's/ *$/./' asked modules modules.caddy
ls -l modules modules.caddy | cut -c1-10
`)
	if want := `In doubt.
Nothing is newer.
In doubt.
root_job caddy unchanged visitor.
root_job caddy unchanged.
root_job caddy unchanged.
github.com/agentoranger/belvedere v0.33.0 v0.34.0 program - -.
example.com/one v1.0.0 v1.1.0 - https://example.com/one -.
example.com/two v1.0.0 - - - [31m-.
-rw-r--r--
-rw-r--r--
`; got != want {
		t.Errorf("the answers and the lists are\n%swant\n%s", got, want)
	}
}

// The Updates page also reads which versions of Alpine and of Go the last
// upgrade replaced, and which newer ones the last check found: what apk said
// of these two packages in this run.
func TestUpdateScriptKeepsWhatThePackageToolSaid(t *testing.T) {
	t.Parallel()
	got := onKiosk(t, []string{"packages"}, `
echo '(1/1) Upgrading go (1.0.0-r0 -> 1.1.0-r0)' >log
apk_says() {
  check=$1
  shift
  began=$(wc -c <log)
  printf '%s\n' "$@" 'OK: 512.0 MiB in 98 packages' >>log
  packages
  cat packages
  echo "--"
}
apk_says '' '( 1/12) Upgrading alpine-release (3.25.1-r0 -> 3.26.0_alpha20261225-r0)' '( 2/12) Upgrading go (1.27.4-r1 -> 1.27.5-r0)' \
  '( 3/12) Upgrading go-doc (1.27.4-r1 -> 1.27.5-r0)' '( 4/12) Installing go (1.27.4-r1)'
apk_says 1 '(1/1) Upgrading go (1.27.5-r0 -> 1.27.6-r0)'
apk_says 1 '(1/2) Upgrading curl (8.17.0-r0 -> 8.17.1-r0)' '(2/2) Downgrading go (1.27.5-r0 -> 1.27.4-r1)'
apk_says '' '(1/1) Upgrading curl (8.17.0-r0 -> 8.17.1-r0)'
apk_says '' '(1/1) Upgrading go (1.27.5-r0 -> 1.27.6-r0)'
ls -l packages | cut -c1-10
`)
	if want := `updated alpine-release 3.25.1 3.26.0
updated go 1.27.4 1.27.5
--
updated alpine-release 3.25.1 3.26.0
updated go 1.27.4 1.27.5
available go 1.27.5 1.27.6
--
updated alpine-release 3.25.1 3.26.0
updated go 1.27.4 1.27.5
--
--
updated go 1.27.5 1.27.6
--
-rw-r--r--
`; got != want {
		t.Errorf("the file says in turn\n%swant\n%s", got, want)
	}
}

// The next run gives the verdict that a run left out. A build that does not
// start on this processor gets none: the one before it takes its place.
func TestUpdateScriptFinishesARunCutShort(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ current, pending, failing, want string }{
		{"v2.12.0-1.27+v3_new", "v2.12.0-1.27+v3_new v2.11.9-1.27_old", "", `The last run ended before Caddy v2.12.0 was verified.
Caddy v2.12.0 is running.
in use: v2.12.0-1.27+v3_new
`},
		{"v2.12.0-1.27+v3_new", "v2.12.0-1.27+v3_new v2.11.9-1.27_old modules", "v2.12.0-1.27+v3_new:health", `The last run ended before Caddy v2.12.0 was verified.
Caddy v2.12.0 with newer modules failed its health check.
Rolled back to Caddy v2.11.9.
Caddy v2.12.0 (1.27+v3_new) is marked as failed.
Failed step: Starting Caddy v2.12.0.
in use: v2.11.9-1.27_old, alert
v2.12.0 1.27+v3_new modules No answer.
`},
		{"v2.12.0-1.27+v4_new", "v2.12.0-1.27+v4_new v2.11.9-1.27_old", "", `The last run ended before Caddy v2.12.0 was verified.
It needs a newer processor: back to Caddy v2.11.9.
in use: v2.11.9-1.27_old
`},
		// A rollback deletes the build before the file, which can also be cut off.
		{"v2.11.9-1.27_old", "v2.12.0-1.27+v3_new v2.11.9-1.27_old", "", "in use: v2.11.9-1.27_old\n"},
		{"v2.12.0-1.27+v3_new", "", "", "in use: v2.12.0-1.27+v3_new\n"},
	} {
		got := onKiosk(t, []string{"part", "about", "title_of", "above", "give_up", "switch", "start", "finish_start"}, night+`
mkdir -p lib/caddy/`+c.current+`
ln -sfn `+c.current+` lib/caddy/current
echo '`+c.pending+`' >pending.caddy
does=finish_start
night '' `+c.failing+`
[ ! -e pending.caddy ] || echo 'The file is still there.'
`)
		if got != c.want {
			t.Errorf("%s in use and %q left: the run reports\n%swant\n%s", c.current, c.pending, got, c.want)
		}
	}
}

// A new release of Belvedere may bring what a build of the web server lacked
// that failed here. What an operator holds back has no cause beside it, and
// stays.
func TestUpdateScriptForgetsFailedWebServers(t *testing.T) {
	t.Parallel()
	got := onKiosk(t, []string{"about", "title_of", "switch", "start"}, night+`
failing= mark= version=v1.3.0 title=v1.3.0 name=v1.3.0-c-1.27_x
for before in v1.3.0-b-1.27_x v1.2.0-a-1.27_x; do
  about visitor
  running=$before
  mkdir -p "$builds/$name"
  printf '%s\n' v2.13.0 'v2.12.0 1.27_a' 'v2.11.9 1.27_b No answer.' >failed.caddy
  start
  cat failed.caddy
done
`)
	if want := `v1.3.0 is running.
v2.13.0
v2.12.0 1.27_a
v2.11.9 1.27_b No answer.
v1.3.0 is running.
v2.13.0
v2.12.0 1.27_a
`; got != want {
		t.Errorf("a build of the same release and a new one leave\n%swant\n%s", got, want)
	}
}

// Root's crontab gets each of the script's two lines that it lacks, once,
// and keeps its other lines, an operator's own start of the script among
// them, and one without a line break at the end. A line that an operator
// turned off stays off. crond is told of a change only.
func TestUpdateScriptAddsWhatRootsCrontabLacks(t *testing.T) {
	t.Parallel()
	const (
		alpine = "0\t2\t*\t*\t*\trun-parts /etc/periodic/daily\n"
		minute = "*\t*\t*\t*\t*\t/usr/local/bin/visitor system\n"
		start  = "@reboot\t/etc/periodic/daily/visitor-update\n"
		weekly = "0\t4\t*\t*\t0\t/etc/periodic/daily/visitor-update --now\n"
	)
	for before, want := range map[string]string{
		"":                      minute + start,
		alpine:                  alpine + minute + start,
		alpine + minute:         alpine + minute + start,
		start + alpine + minute: start + alpine + minute,
		minute + "#" + start:    minute + "#" + start,
		weekly + minute:         weekly + minute + start,

		strings.TrimSuffix(minute, "\n"): minute + start,
	} {
		folder := t.TempDir()
		if before != "" {
			if err := os.WriteFile(filepath.Join(folder, "root"), []byte(before), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if want != before {
			want += "crond reads the file of root\n"
		}
		// Two runs, of which the second finds nothing to add.
		got, err := shell(t, []string{"tasks"}, "cd "+folder+`
begin() { :; }
note() { :; }
tasks
tasks
cat root
[ ! -e cron.update ] || echo "crond reads the file of $(uniq cron.update)"`, "/etc/crontabs", folder)
		if got != want || err != nil {
			t.Errorf("two runs over the crontab %q leave %q, error %v; want %q", before, got, err, want)
		}
	}
}
