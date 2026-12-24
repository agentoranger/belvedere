package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The messages of a report, as govulncheck v1.11.0 writes them. Every
// advisory and module here is made up.
const (
	configSource = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.11.0","db":"https://vuln.go.dev","db_last_modified":"2027-01-12T10:00:00Z","go_version":"go1.27.5","scan_level":"symbol","scan_mode":"source"}}`
	configBinary = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.11.0","db":"https://vuln.go.dev","db_last_modified":"2027-01-12T10:00:00Z","scan_level":"symbol","scan_mode":"binary"}}`
	progress     = `{"progress":{"message":"Fetching vulnerabilities from the database..."}}`
	modulesOf    = `{"SBOM":{"go_version":"go1.27.5","modules":[{"path":"example.com/kiosk"},{"path":"example.com/used","version":"v0.0.4"},{"path":"stdlib","version":"v1.27.5"}],"roots":["example.com/kiosk"]}}`
	text         = `{"osv":{"id":"GO-0000-0001","summary":"Made | up","aliases":["CVE-0000-0001","GHSA-0000"],"affected":[{"package":{"name":"example.com/unused"}}]}}`
	inModule     = `{"finding":{"osv":"GO-0000-0001","fixed_version":"v0.0.2","trace":[{"module":"example.com/unused","version":"v0.0.1"}]}}`
	inPackage    = `{"finding":{"osv":"GO-0000-0003","trace":[{"module":"example.com/used","version":"v0.0.4","package":"example.com/used/parse"}]}}`
	inFunction   = `{"finding":{"osv":"GO-0000-0002","fixed_version":"v0.0.5","trace":[{"module":"example.com/used","version":"v0.0.4","package":"example.com/used/parse","function":"Read","receiver":"*File"},{"module":"example.com/kiosk","package":"example.com/kiosk/internal/media","function":"Open"}]}}`

	caddyModules = `{"SBOM":{"go_version":"go1.27.4","modules":[{"path":"caddy"},{"path":"github.com/caddyserver/caddy/v2","version":"v2.0.1"},{"path":"example.com/Used","version":"v0.0.3+incompatible"},{"path":"stdlib","version":"v1.27.4"}]}}`
	inCaddy      = `{"finding":{"osv":"GO-0000-0001","fixed_version":"v1.27.5","trace":[{"module":"stdlib","version":"v1.27.4","package":"net/http","function":"Get"}]}}`
)

// kiosk is a kiosk's list as the end-to-end run writes it, cut down. Two of
// its packages come from one source.
const kiosk = `listed 2027-01-12T10:00:00Z
Alpine 3.25.1
20616f3437b5175ba0aa034a6dc9a4c3f9c4b6e7412de6afe072ce5bb6cc9f93  /usr/local/lib/visitor/current/visitor
f3328aa48328c4d730f37fbb70f0ece18c4fc0dbf2296c1826120d703a597f3a  /usr/sbin/caddy
go version go1.27.5 linux/amd64
/usr/local/lib/visitor/current/visitor: go1.27.5
	dep	example.com/earlier	v0.0.1	h1:abc=
v2.0.1
go	go1.27.4
path	caddy
mod	caddy	(devel)	
dep	github.com/caddyserver/caddy/v2	v2.0.1	
dep	example.com/Used	v0.0.3+incompatible	
build	CGO_ENABLED=1

busybox-binsh-1.38.0-r13 x86_64 {busybox} (GPL-2.0-only) [installed]
libssl3-3.5.10-r0 x86_64 {openssl} (Apache-2.0) [installed]
openssh-server-10.6_p2-r0 x86_64 {openssh} (SSH-OpenSSH) [installed]
openssl-3.5.10-r0 x86_64 {openssl} (Apache-2.0) [installed]
`

const build = `visitor: go1.27.5
	path	example.com/kiosk/cmd/visitor
	mod	example.com/kiosk	(devel)	
	dep	example.com/used	v0.0.4	
	build	CGO_ENABLED=0
`

// page is a SECURITY.md with three assessed rows: one found again, one whose
// advisory is gone, and one of Alpine's.
const page = "# Security\n\nBefore.\n\n" + begin + `Scanned on January 1, 2027:

| Advisory | Where | How close | Assessment |
| --- | --- | --- | --- |
| [GO-0000-0002](https://pkg.go.dev/vuln/GO-0000-0002) | Belvedere: example.com/used 0.0.3 | called | Not affected. It reads no files. |
| [GO-0000-0009](https://pkg.go.dev/vuln/GO-0000-0009) | Caddy: example.com/gone 0.0.1 | called | Affected. An old one. |
| [ALPINE-CVE-0000-0001](https://osv.dev/vulnerability/ALPINE-CVE-0000-0001)<br>Text | Alpine: openssl 3.5.9-r0 | installed | Affected. Wait for the package. |
` + end + "\nAfter.\n"

// answered is OSV's answer for the packages of kiosk. The first result is
// for the version known to have advisories.
const answered = `{"results":[{"vulns":[{"id":"ALPINE-CVE-0000-0009"}],"next_page_token":"more"},{},{"vulns":[{"id":"ALPINE-CVE-0000-0002"},{"id":"ALPINE-CVE-0000-0001"}]},{}]}`

// scene is the folder that the builder's script leaves, and OSV's answer.
type scene struct {
	t      *testing.T
	folder string
	files  map[string]string
	answer string
	asked  []string
}

func newScene(t *testing.T) *scene {
	return &scene{t: t, folder: t.TempDir(), answer: answered, files: map[string]string{
		"kiosk.txt":   kiosk,
		"build.txt":   build,
		"page.md":     page,
		"source.json": strings.Join([]string{configSource, progress, modulesOf, text, inModule, inPackage}, "\n"),
		"binary.json": strings.Join([]string{configBinary, modulesOf, text, inModule, inFunction}, "\n"),
		"caddy.json":  strings.Join([]string{configSource, caddyModules, text, inCaddy}, "\n"),
	}}
}

// run runs the command on the scene and returns what it printed.
func (s *scene) run() string {
	s.t.Helper()
	for name, body := range s.files {
		if err := os.WriteFile(filepath.Join(s.folder, name), []byte(body), 0o600); err != nil {
			s.t.Fatal(err)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var asked struct {
			Queries []struct {
				Package struct{ Name, Ecosystem string }
				Version string
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
			s.t.Errorf("the request cannot be read: %v", err)
		}
		for _, q := range asked.Queries {
			s.asked = append(s.asked, q.Package.Ecosystem+" "+q.Package.Name+" "+q.Version)
		}
		if s.answer == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		io.WriteString(w, s.answer)
	}))
	defer server.Close()
	var out strings.Builder
	at := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	if err := run(s.folder, "v1.2.3", filepath.Join(s.folder, "page.md"), server.URL, at, &out); err != nil {
		s.t.Fatal(err)
	}
	return out.String()
}

func (s *scene) left(name string) string {
	s.t.Helper()
	body, err := os.ReadFile(filepath.Join(s.folder, name))
	if err != nil {
		s.t.Fatal(err)
	}
	return string(body)
}

func contains(t *testing.T, what, body string, wanted ...string) {
	t.Helper()
	for _, want := range wanted {
		if !strings.Contains(body, want) {
			t.Errorf("%s lacks %q:\n%s", what, want, body)
		}
	}
}

// Every part's advisories are in the table, once each and at the closest
// level that a scan saw, and an assessment stays with its row.
func TestTableHoldsEveryPartsAdvisoriesWithTheirAssessments(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	out := s.run()
	contains(t, "the output", out,
		"the source: govulncheck 1.11.0, Go 1.27.5, 3 modules, Go's advisory database of 2027-01-12: 2 advisories\n",
		"  called    GO-0000-0001  Caddy: Go's standard library 1.27.4 (fixed in 1.27.5): net/http.Get\n",
		"  present   GO-0000-0002  Belvedere: example.com/used 0.0.4 (fixed in 0.0.5): example.com/used/parse.*File.Read\n")
	const want = `Scanned on January 15, 2027:

- **The source:** govulncheck 1.11.0, Go 1.27.5, 3 modules, Go's advisory database of 2027-01-12. 2 advisories.
- **The build:** govulncheck 1.11.0, Go 1.27.5, 3 modules, Go's advisory database of 2027-01-12. 2 advisories.
- **Caddy:** govulncheck 1.11.0, Go 1.27.4, 4 modules, Go's advisory database of 2027-01-12. 1 advisory.
- **Alpine's packages:** OSV, Alpine 3.25.1, 4 packages from 3 sources. 2 advisories.

| Advisory | Where | How close | Assessment |
| --- | --- | --- | --- |
| [ALPINE-CVE-0000-0001](https://osv.dev/vulnerability/ALPINE-CVE-0000-0001) | Alpine: openssl 3.5.10-r0 | installed | Affected. Wait for the package. |
| [ALPINE-CVE-0000-0002](https://osv.dev/vulnerability/ALPINE-CVE-0000-0002) | Alpine: openssl 3.5.10-r0 | installed | Under review. |
| [GO-0000-0001](https://pkg.go.dev/vuln/GO-0000-0001) CVE-0000-0001<br>Made up | Belvedere: example.com/unused 0.0.1 (fixed in 0.0.2) | required | Under review. |
| [GO-0000-0003](https://pkg.go.dev/vuln/GO-0000-0003) | Belvedere: example.com/used 0.0.4 | imported | Under review. |
| [GO-0000-0001](https://pkg.go.dev/vuln/GO-0000-0001) CVE-0000-0001<br>Made up | Caddy: Go's standard library 1.27.4 (fixed in 1.27.5) | called | Under review. |
| [GO-0000-0002](https://pkg.go.dev/vuln/GO-0000-0002) | Belvedere: example.com/used 0.0.4 (fixed in 0.0.5) | present | Not affected. It reads no files. |
`
	if got := s.left("advisories.md"); got != want {
		t.Errorf("the table is\n%s\nwant\n%s", got, want)
	}
	if got := s.left("SECURITY.md"); got != "# Security\n\nBefore.\n\n"+begin+want+end+"\nAfter.\n" {
		t.Errorf("the document around the table changed:\n%s", got)
	}
	if got := strings.Join(s.asked, ", "); got != "Alpine:v3.25 openssl 1.0.0-r0, Alpine:v3.25 busybox 1.38.0-r13, Alpine:v3.25 openssl 3.5.10-r0, Alpine:v3.25 openssh 10.6_p2-r0" {
		t.Errorf("asked OSV for %q, want each source once, after the version known to have advisories", got)
	}
	// The table it wrote is one it can read: a second run changes nothing.
	s.files["page.md"] = s.left("SECURITY.md")
	s.run()
	if got := s.left("SECURITY.md"); got != s.files["page.md"] {
		t.Errorf("a second run changed the document:\n%s", got)
	}
}

func TestNothingFoundLeavesNoTable(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.files["source.json"] = configSource + modulesOf
	s.files["binary.json"] = configBinary + modulesOf
	s.files["caddy.json"] = configSource + caddyModules
	s.answer = `{"results":[{"vulns":[{"id":"ALPINE-CVE-0000-0009"}]},{},{},{}]}`
	s.run()
	if table := s.left("advisories.md"); strings.Count(table, ". No advisories.\n") != 4 || strings.Contains(table, "|") {
		t.Errorf("want four scans without an advisory and no table:\n%s", table)
	}
	contains(t, "the parts list", s.left("parts.cdx.json"), `"vulnerabilities": []`)
}

// The scan of a part that did not run says so, keeps what was known of the
// part, and publishes no reason, which can name the lab's addresses.
func TestScanThatDidNotRunKeepsTheRowsBefore(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.files["caddy.json"] = ""
	s.answer = ""
	out := s.run()
	contains(t, "the output", out, "NOT SCANNED: Caddy: it has no configuration message\n", "NOT SCANNED: Alpine's packages: OSV answered 503")
	table := s.left("advisories.md")
	contains(t, "the table", table, "- **Caddy: NOT SCANNED.** ", "- **Alpine's packages: NOT SCANNED.** ",
		"| Caddy: example.com/gone 0.0.1 | called | Affected. An old one. |\n",
		"<br>Text | Alpine: openssl 3.5.9-r0 | installed | Affected. Wait for the package. |\n")
	if strings.Contains(table, "503") || strings.Contains(table, "configuration") {
		t.Errorf("the table gives the reason:\n%s", table)
	}
	parts := s.left("parts.cdx.json")
	contains(t, "the parts list", parts, `"value": "NOT SCANNED"`, `"purl": "pkg:apk/alpine/libssl3@3.5.10-r0?arch=x86_64`)
	if strings.Contains(parts, "GO-0000-0009") || strings.Contains(parts, "503") {
		t.Errorf("the parts list has a finding of an earlier scan, or the reason:\n%s", parts)
	}
}

// Caddy is built again for its scan, so a scan of other modules than the
// kiosk's says nothing about the kiosk's.
func TestScanOfAnotherCaddyDoesNotCount(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ old, new, want string }{
		"another version": {`"v2.0.1"`, `"v2.0.2"`, `has github.com/caddyserver/caddy/v2 v2.0.2, and the kiosk's "v2.0.1"`},
		"one more":        {`{"path":"stdlib"`, `{"path":"example.com/more","version":"v0.0.1"},{"path":"stdlib"`, `has example.com/more v0.0.1, and the kiosk's ""`},
		"one less":        {`{"path":"example.com/Used","version":"v0.0.3+incompatible"},`, "", "lacks example.com/Used"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t)
			s.files["caddy.json"] = strings.Replace(s.files["caddy.json"], test.old, test.new, 1)
			contains(t, "the output", s.run(), "NOT SCANNED: Caddy: built again it "+test.want)
		})
	}
	t.Run("replaced on the kiosk", func(t *testing.T) {
		t.Parallel()
		s := newScene(t)
		s.files["kiosk.txt"] = strings.Replace(kiosk, "v0.0.3+incompatible\t\n", "v0.0.3+incompatible\t\n=>\texample.com/fork\tv0.0.9\t\n", 1)
		contains(t, "the output", s.run(), "NOT SCANNED: Caddy: built again it has example.com/Used")
	})
}

// Nothing is known from each of these, so none may read as nothing found.
func TestReportThatIsNotWholeReadsNotScanned(t *testing.T) {
	t.Parallel()
	levelModule := strings.Replace(configSource, `"scan_level":"symbol"`, `"scan_level":"module"`, 1)
	undated := strings.Replace(configSource, `"db_last_modified":"2027-01-12T10:00:00Z",`, "", 1)
	for name, test := range map[string]struct {
		lines []string
		want  string
	}{
		"an empty file":               {nil, "no configuration message"},
		"progress only":               {[]string{progress}, "no configuration message"},
		"cut within a message":        {[]string{configSource, modulesOf, inModule[:40]}, "a message cannot be read"},
		"no JSON":                     {[]string{"govulncheck: loading packages: exit status 1"}, "a message cannot be read"},
		"a scan of the binary":        {[]string{configBinary, modulesOf}, `in mode "binary"`},
		"a scan of modules only":      {[]string{levelModule, modulesOf}, `at the "module" level, not at the "symbol" level`},
		"no date of the database":     {[]string{undated, modulesOf}, "how old the advisory database was"},
		"no list of modules":          {[]string{configSource, inModule}, "does not list the Go version"},
		"a list without modules":      {[]string{configSource, `{"SBOM":{"go_version":"go1.27.5"}}`}, "does not list the Go version"},
		"a list without Go version":   {[]string{configSource, `{"SBOM":{"modules":[{"path":"example.com/kiosk"}]}}`}, "does not list the Go version"},
		"a finding without a trace":   {[]string{configSource, modulesOf, `{"finding":{"osv":"GO-0000-0001"}}`}, "names no advisory or no module"},
		"a finding without advisory":  {[]string{configSource, modulesOf, `{"finding":{"trace":[{"module":"example.com/used"}]}}`}, "names no advisory or no module"},
		"a finding without module":    {[]string{configSource, modulesOf, `{"finding":{"osv":"GO-0000-0001","trace":[{"package":"example.com/used/parse"}]}}`}, "names no advisory or no module"},
		"a finding of the wrong type": {[]string{configSource, modulesOf, `{"finding":"none"}`}, "its finding message cannot be used"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t)
			s.files["source.json"] = strings.Join(test.lines, "\n")
			out := s.run()
			line, _, _ := strings.Cut(out, "\n")
			if !strings.HasPrefix(line, "NOT SCANNED: the source: ") || !strings.Contains(line, test.want) {
				t.Errorf("the output begins with %q, want NOT SCANNED with the reason %q", line, test.want)
			}
			contains(t, "the table", s.left("advisories.md"), "- **The source: NOT SCANNED.** ")
		})
	}
}

func TestLookupWithoutAWholeAnswerReadsNotScanned(t *testing.T) {
	t.Parallel()
	const some = `{"vulns":[{"id":"ALPINE-CVE-0000-0009"}]}`
	for name, test := range map[string]struct{ list, answer, want string }{
		"an Alpine release OSV does not know": {kiosk, `{"results":[{},{},{},{}]}`, "no advisories for Alpine 3.25"},
		"too few results":                     {kiosk, `{"results":[` + some + `,{}]}`, "answered for 2 of 4 packages"},
		"a package with more pages":           {kiosk, `{"results":[` + some + `,{},{"next_page_token":"more"},{}]}`, "cut its answer for openssl short"},
		"no JSON":                             {kiosk, "<html>", "cannot be read"},
		"a list without packages":             {"Alpine 3.25.1\n", "{}", "no Alpine release or no package"},
		"a list without a release":            {strings.Replace(kiosk, "Alpine 3", "Other 3", 1), "{}", "no Alpine release or no package"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t)
			s.files["kiosk.txt"], s.answer = test.list, test.answer
			out := s.run()
			_, line, _ := strings.Cut(out, "NOT SCANNED: Alpine's packages: ")
			if line, _, _ = strings.Cut(line, "\n"); !strings.Contains(line, test.want) {
				t.Errorf("the reason is %q, want %q:\n%s", line, test.want, out)
			}
		})
	}
}

// A document without the place for the table is left as it is.
func TestDocumentWithoutAPlaceForTheTableFails(t *testing.T) {
	t.Parallel()
	for name, document := range map[string]string{"none": "# Security\n", "no end": "# Security\n" + begin} {
		if _, _, _, err := split(document); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

// The parts list ties each advisory to the components it names, with the
// assessment as CycloneDX calls it.
func TestPartsListNamesEveryPartAndItsAdvisories(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.run()
	var list document
	if err := json.Unmarshal([]byte(s.left("parts.cdx.json")), &list); err != nil {
		t.Fatal(err)
	}
	if list.Format != "CycloneDX" || list.Spec != "1.6" || list.Metadata.Component.Version != "v1.2.3" || list.Metadata.Timestamp != "2027-01-15T08:00:00Z" {
		t.Errorf("the head is %+v, want CycloneDX 1.6 for v1.2.3 at the time of the run", list.Metadata)
	}
	purls, seen := map[string]string{}, 0
	var walk func([]component)
	walk = func(all []component) {
		for _, c := range all {
			seen++
			purls[c.Ref] = c.PURL
			walk(c.Components)
		}
	}
	walk(list.Components)
	for ref, want := range map[string]string{
		"Belvedere/example.com/used": "pkg:golang/example.com/used@v0.0.4",
		"Belvedere/stdlib":           "pkg:golang/std@1.27.5",
		"Caddy/example.com/Used":     "pkg:golang/example.com/used@v0.0.3+incompatible",
		"Caddy/stdlib":               "pkg:golang/std@1.27.4",
		"Alpine/openssh-server":      "pkg:apk/alpine/openssh-server@10.6_p2-r0?arch=x86_64&distro=alpine-3.25.1&upstream=openssh",
	} {
		if purls[ref] != want {
			t.Errorf("%s has the package URL %q, want %q", ref, purls[ref], want)
		}
	}
	if seen != len(purls) || purls["Belvedere/example.com/earlier"] != "" {
		t.Errorf("%d components under %d names, want each name once and none from the kiosk's own build", seen, len(purls))
	}
	states := map[string]string{}
	for _, v := range list.Vulnerabilities {
		var refs []string
		for _, a := range v.Affects {
			if _, ok := purls[a.Ref]; !ok && a.Ref != "Belvedere/example.com/unused" {
				t.Errorf("%s names %s, which is not in the list", v.ID, a.Ref)
			}
			refs = append(refs, a.Ref)
		}
		states[v.ID+" "+strings.Join(refs, " ")] = v.Analysis.State + ": " + v.Analysis.Detail
	}
	for key, want := range map[string]string{
		"GO-0000-0002 Belvedere/example.com/used":            "not_affected: It reads no files.",
		"GO-0000-0001 Caddy/stdlib":                          "in_triage: ",
		"ALPINE-CVE-0000-0001 Alpine/libssl3 Alpine/openssl": "exploitable: Wait for the package.",
	} {
		if states[key] != want {
			t.Errorf("%s is assessed as %q, want %q; all: %v", key, states[key], want, states)
		}
	}
}

// The repository's own table is edited by hand in its last column. A row
// that cannot be read would lose its assessment at the next scan.
func TestSecurityPageCanBeRead(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../../SECURITY.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, _, err := split(string(body))
	if err != nil {
		t.Fatal(err)
	}
	found := rows(table)
	if lines := strings.Count(table, "\n| ["); lines != len(found) {
		t.Errorf("%d of the table's %d rows can be read", len(found), lines)
	}
	for _, r := range found {
		if !strings.HasPrefix(r.assessment, states[r.state()].words) {
			t.Errorf("%s of %s: the assessment %q begins with none of the three words", r.id, r.part, r.assessment)
		}
		if r.state() != underReview && r.assessment == states[r.state()].words {
			t.Errorf("%s of %s: the assessment gives no reason", r.id, r.part)
		}
	}
}
