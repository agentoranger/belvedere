package main

import (
	"encoding/json"
	"fmt"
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
f3328aa48328c4d730f37fbb70f0ece18c4fc0dbf2296c1826120d703a597f3a  /usr/local/bin/caddy
go version go1.27.5 linux/amd64
/usr/local/lib/visitor/current/visitor: go1.27.5
	dep	example.com/earlier	v0.0.1	h1:abc=
v2.0.1 h1:abc=
go	go1.27.4
path	caddy
mod	caddy	(devel)	
dep	github.com/caddyserver/caddy/v2	v2.0.1	
dep	example.com/Used	v0.0.3+incompatible	
build	CGO_ENABLED=0
build	GOFIPS140=v0.0.7-0123abcd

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

// page is a SECURITY.md with the place for the assessment.
const page = "# Security\n\nBefore.\n\n" + begin + "An earlier one.\n" + end + "\nAfter.\n"

// judged is a dataset: two advisories that are found, one that is not found
// again, one that was fixed, and one that affects a kiosk and is gone.
const judged = `[
{"id":"ALPINE-CVE-0000-0001","component":"Alpine Linux","status":"affected","assessed":"2027-01-10","title":"A title","impact":"Denial of service",
 "summary":"A summary.","description":"A description.","mitigation":"Restrict access.","remediation":"Pending package","resolution":"It is pending."},
{"id":"GO-0000-0002","component":"Belvedere","status":"not_affected","assessed":"2027-01-10","detection":"Function present","justification":"vulnerable_code_not_in_execute_path","statement":"No files are read."},
{"id":"GO-0000-0007","component":"Caddy","status":"not_affected","assessed":"2027-01-10","detection":"Module dependency","justification":"vulnerable_code_not_present","statement":"It is not used."},
{"id":"GO-0000-0008","component":"Caddy","status":"fixed","assessed":"2027-01-10","title":"An old one","statement":"Corrected in 0.0.3."},
{"id":"GO-0000-0009","component":"Caddy","status":"affected","assessed":"2027-01-10","title":"A lost one","impact":"Data loss",
 "summary":"A second summary.","description":"More.","mitigation":"Do nothing.","remediation":"Pending","resolution":"None yet."}
]`

// answered is OSV's answer for the packages of kiosk. The first result is
// for the version known to have advisories.
const answered = `{"results":[{"vulns":[{"id":"ALPINE-CVE-0000-0009"}],"next_page_token":"more"},{},{"vulns":[{"id":"ALPINE-CVE-0000-0002"},{"id":"ALPINE-CVE-0000-0001"}]},{}]}`

// records are the records of the public databases, by the request's path.
// A path without one is answered with 404, and an empty one with 503.
var records = map[string]string{
	"/vulns/ALPINE-CVE-0000-0001": `{"summary":"Not shown"}`,
	"/vulns/ALPINE-CVE-0000-0002": `{"upstream":["CVE-0000-0002"]}`,
	"/vulns/GO-0000-0001":         `{"aliases":["GHSA-0000"]}`,
	"/vulns/GO-0000-0002":         `{"aliases":["CVE-0000-0005"],"summary":"A <b>second</b>"}`,
	"/vulns/GO-0000-0003":         `{}`,
	// The authority's own score stands before another's, and the newer
	// version of CVSS before the older.
	"/cve/CVE-0000-0001": `{"containers":{"cna":{"providerMetadata":{"shortName":"GitHub_M"},"metrics":[
		{"cvssV3_1":{"baseScore":1.1,"baseSeverity":"LOW","vectorString":"CVSS:3.1/AV:L/AC:L"}},
		{"cvssV4_0":{"baseScore":8.7,"baseSeverity":"HIGH","vectorString":"CVSS:4.0/AV:N/AC:L"}}]},
		"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[{"cvssV3_1":{"baseScore":2.2,"baseSeverity":"LOW","vectorString":"CVSS:3.1/AV:L/AC:L"}}]}]}}`,
	"/cve/CVE-0000-0002": `{"containers":{"cna":{"providerMetadata":{"shortName":"Go"}},"adp":[{"providerMetadata":{"shortName":"CISA-ADP"},"metrics":[
		{"other":{"type":"ssvc"}},{"cvssV3_1":{"baseScore":7.5,"baseSeverity":"HIGH","vectorString":"CVSS:3.1/AV:A/AC:L"}}]}]}}`,
	"/cve/CVE-0000-0005": "",
}

// scene is the folder that the builder's script leaves, the repository, and
// what the public databases answer.
type scene struct {
	t            *testing.T
	folder, tree string
	files        map[string]string // in folder
	page, judged string
	answer       string
	asked        []string
	records      map[string]string // in place of those in records
}

func newScene(t *testing.T) *scene {
	return &scene{t: t, folder: t.TempDir(), tree: t.TempDir(), page: page, judged: judged, answer: answered, files: map[string]string{
		"kiosk.txt":   kiosk,
		"build.txt":   build,
		"scanned.txt": "2027-01-15T07:59:00Z\n",
		"source.json": strings.Join([]string{configSource, progress, modulesOf, text, inModule, inPackage}, "\n"),
		"binary.json": strings.Join([]string{configBinary, modulesOf, text, inModule, inFunction}, "\n"),
		"caddy.json":  strings.Join([]string{configSource, caddyModules, text, inCaddy}, "\n"),
		// Of the program in kiosk.
		"caddy.sha256": "f3328aa48328c4d730f37fbb70f0ece18c4fc0dbf2296c1826120d703a597f3a\n",
	}}
}

func (s *scene) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/querybatch" {
		body, ok := s.records[r.URL.Path]
		if !ok {
			body, ok = records[r.URL.Path]
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
		} else if body == "" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		io.WriteString(w, body)
		return
	}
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
}

// try runs the command on the scene and returns what it printed.
func (s *scene) try() (string, error) {
	s.t.Helper()
	write := func(name, body string) {
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			s.t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			s.t.Fatal(err)
		}
	}
	for name, body := range s.files {
		write(filepath.Join(s.folder, name), body)
	}
	write(filepath.Join(s.tree, "SECURITY.md"), s.page)
	write(filepath.Join(s.tree, "security/assessments.json"), s.judged)
	server := httptest.NewServer(s)
	defer server.Close()
	var out strings.Builder
	at := time.Date(2027, 1, 15, 8, 0, 0, 0, time.UTC)
	err := run(s.folder, "v1.2.3", s.tree, addresses{osv: server.URL + "/", cve: server.URL + "/cve/"}, at, &out)
	return out.String(), err
}

func (s *scene) run() string {
	s.t.Helper()
	out, err := s.try()
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}

func (s *scene) left(name string) string {
	s.t.Helper()
	body, err := os.ReadFile(filepath.Join(s.folder, name))
	if err != nil {
		s.t.Fatal(err)
	}
	return string(body)
}

// read reads one of the files for publication, and fails on what its type
// does not have.
func (s *scene) read(kind string, into any) {
	s.t.Helper()
	dec := json.NewDecoder(strings.NewReader(s.left("belvedere-v1.2.3." + kind + ".json")))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		s.t.Fatalf("%s: %v", kind, err)
	}
}

func contains(t *testing.T, what, body string, wanted ...string) {
	t.Helper()
	for _, want := range wanted {
		if !strings.Contains(body, want) {
			t.Errorf("%s lacks %q:\n%s", what, want, body)
		}
	}
}

// Every advisory is reported once for each component, at the closest level
// that a scan saw, with its published rating and the recorded assessment.
func TestReportHasEveryAdvisoryWithItsAssessment(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	out := s.run()
	contains(t, "the output", out,
		"Application source: govulncheck 1.11.0, Go 1.27.5, 3 modules: 2 advisories\n",
		"under_investigation  Function reachable  CVE-0000-0001  Caddy: Go standard library 1.27.4: net/http.Get\n",
		"\n  1 not affected, as assessed; belvedere-v1.2.3.security.json has every advisory with its functions\n",
		"Caddy and Alpine's packages are those of a kiosk on January 12, 2027 (3 days before the scan)\n",
		"severity unavailable: GO-0000-0002: 127.0.0.1", " answered 503",
		"GO-0000-0007 in Caddy is no longer found: ", "GO-0000-0009 in Caddy is no longer found: ")
	const want = `**8 advisories identified · 2 affected · 1 not affected · 4 under investigation · 1 fixed**

| Component | Advisories | Affected | Not affected | Under investigation | Fixed |
| --- | --- | --- | --- | --- | --- |
| Belvedere | 3 | 0 | 1 | 2 | 0 |
| Caddy | 3 | 1 | 0 | 1 | 1 |
| Alpine Linux | 2 | 1 | 0 | 1 | 0 |
| **Total** | 8 | 2 | 1 | 4 | 1 |

Assessments reflect the standard Belvedere deployment configuration as of the scan date. Installed component versions may differ following automatic updates.

#### Affected components

**CVE-0000-0001: A title**

| Property | Details |
| --- | --- |
| Status | Affected |
| Component | Alpine Linux |
| Severity | 8.7 High (CVSS 4.0, GitHub) |
| Impact | Denial of service |
| Exposure | Network |
| Detection level | Package installed |
| Advisory | [CVE-0000-0001](https://www.cve.org/CVERecord?id=CVE-0000-0001), [ALPINE-CVE-0000-0001](https://osv.dev/vulnerability/ALPINE-CVE-0000-0001) |
| Remediation | Pending package |

**Description:** A description.

| Affected dependency | Installed version | Fixed version |
| --- | --- | --- |
| libssl3 | 3.5.10-r0 | None |
| openssl | 3.5.10-r0 | None |

**Mitigation:** Restrict access.

**Resolution:** It is pending.

**GO-0000-0009: A lost one**

| Property | Details |
| --- | --- |
| Status | Affected |
| Component | Caddy |
| Severity | Unavailable |
| Impact | Data loss |
| Exposure | Not rated |
| Detection level | Not detected |
| Advisory | [GO-0000-0009](https://pkg.go.dev/vuln/GO-0000-0009) |
| Remediation | Pending |

**Description:** More.

**Mitigation:** Do nothing.

**Resolution:** None yet.

#### Under investigation

| Advisory | Component | Dependency | Detection level | Severity |
| --- | --- | --- | --- | --- |
| [CVE-0000-0001](https://www.cve.org/CVERecord?id=CVE-0000-0001)<br>[GO-0000-0001](https://pkg.go.dev/vuln/GO-0000-0001)<br>Made up | Belvedere | example.com/unused 0.0.1 | Module dependency | 8.7 High (CVSS 4.0, GitHub) |
| [CVE-0000-0001](https://www.cve.org/CVERecord?id=CVE-0000-0001)<br>[GO-0000-0001](https://pkg.go.dev/vuln/GO-0000-0001)<br>Made up | Caddy | Go standard library 1.27.4 | Function reachable | 8.7 High (CVSS 4.0, GitHub) |
| [CVE-0000-0002](https://www.cve.org/CVERecord?id=CVE-0000-0002)<br>[ALPINE-CVE-0000-0002](https://osv.dev/vulnerability/ALPINE-CVE-0000-0002)<br>ALPINE-CVE-0000-0002 | Alpine Linux | libssl3 3.5.10-r0<br>openssl 3.5.10-r0 | Package installed | 7.5 High (CVSS 3.1, CISA) |
| [GO-0000-0003](https://pkg.go.dev/vuln/GO-0000-0003)<br>GO-0000-0003 | Belvedere | example.com/used 0.0.4 | Package imported | Not rated |

#### Fixed

| Advisory | Component | Severity | Resolution |
| --- | --- | --- | --- |
| [GO-0000-0008](https://pkg.go.dev/vuln/GO-0000-0008)<br>An old one | Caddy | Unavailable | Corrected in 0.0.3. |

#### Unaffected components

<details>
<summary><strong>View 1 advisory assessed as not affected</strong></summary>

| Advisory | Component | Dependency | Detection level | Severity | Justification |
| --- | --- | --- | --- | --- | --- |
| [CVE-0000-0005](https://www.cve.org/CVERecord?id=CVE-0000-0005)<br>[GO-0000-0002](https://pkg.go.dev/vuln/GO-0000-0002) | Belvedere | example.com/used 0.0.4 | Function present | Unavailable | No files are read. |

</details>

#### Scan coverage

<details>
<summary><strong>View scan targets, scanner versions and database dates</strong></summary>

| Target | Scanner | Platform | Inventory | Advisories | Database last modified |
| --- | --- | --- | --- | --- | --- |
| Application source | govulncheck 1.11.0 | Go 1.27.5 | 3 modules | 2 | January 12, 2027 (3 days before the scan) |
| Application binary | govulncheck 1.11.0 | Go 1.27.5 | 3 modules | 2 | January 12, 2027 (3 days before the scan) |
| Caddy | govulncheck 1.11.0 | Go 1.27.4 | 4 modules | 1 | January 12, 2027 (3 days before the scan) |
| Alpine Linux packages | OSV | Alpine Linux 3.25.1 | 4 packages | 2 | Queried at the time of the scan |

Scan date: January 15, 2027 (UTC)

Package inventory: January 12, 2027 (3 days before the scan)

Not covered: golang.org/fips140 v0.0.7-0123abcd, the validated cryptographic module of Caddy. The scanner assesses Go's cryptography by the Go version, so a vulnerability that Go has corrected since the validation and that remains in the module is not reported.

</details>
`
	if got := s.left("assessment.md"); got != want {
		t.Errorf("the report is\n%s\nwant\n%s", got, want)
	}
	if got := s.left("SECURITY.md"); got != "# Security\n\nBefore.\n\n"+begin+want+end+"\nAfter.\n" {
		t.Errorf("the document around the assessment changed:\n%s", got)
	}
	if got, want := s.left("notice.md"), "> [!WARNING]\n> **CVE-0000-0001: Denial of service in Alpine Linux**\n>\n> A summary.\n>\n> Restrict access.\n\n"+
		"> [!WARNING]\n> **GO-0000-0009: Data loss in Caddy**\n>\n> A second summary.\n>\n> Do nothing.\n\n"; got != want {
		t.Errorf("the notice is\n%s\nwant\n%s", got, want)
	}
	if got := strings.Join(s.asked, ", "); got != "Alpine:v3.25 openssl 1.0.0-r0, Alpine:v3.25 busybox 1.38.0-r13, Alpine:v3.25 openssl 3.5.10-r0, Alpine:v3.25 openssh 10.6_p2-r0" {
		t.Errorf("asked OSV for %q, want each source once, after the version known to have advisories", got)
	}
}

// The three files say the same as the report, each in its own terms.
func TestFilesAgreeWithTheReport(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.run()
	var (
		whole assessment
		bill  document
		open  vexDocument
	)
	s.read("security", &whole)
	s.read("cdx", &bill)
	s.read("openvex", &open)
	if whole.Product.Version != "v1.2.3" || !whole.Complete || whole.ScannedAt.Format(time.RFC3339) != "2027-01-15T07:59:00Z" || whole.GeneratedAt.Format(time.RFC3339) != "2027-01-15T08:00:00Z" {
		t.Errorf("the assessment is of %+v, scanned at %v, generated at %v", whole.Product, whole.ScannedAt, whole.GeneratedAt)
	}
	for _, scan := range whole.Coverage {
		if at := scan.InventoriedAt; (at != nil) != (scan.Component != partService) || at != nil && at.Format(time.RFC3339) != "2027-01-12T10:00:00Z" {
			t.Errorf("%s has an inventory of %v, want the time of the kiosk's list for what the kiosk installed", scan.Target, at)
		}
		if want := map[bool]string{true: "golang.org/fips140 v0.0.7-0123abcd"}[scan.Component == partCaddy]; scan.NotCovered != want {
			t.Errorf("%s is said not to cover %q, want %q", scan.Target, scan.NotCovered, want)
		}
	}
	if want := repository + "/releases/download/v1.2.3/belvedere-v1.2.3.openvex.json"; open.ID != want {
		t.Errorf("the OpenVEX document is %s, want its own address %s", open.ID, want)
	}
	if len(whole.Vulnerabilities) != 8 || len(bill.Vulnerabilities) != 8 || len(open.Statements) != 8 {
		t.Fatalf("%d, %d and %d advisories, want 8 in each file", len(whole.Vulnerabilities), len(bill.Vulnerabilities), len(open.Statements))
	}
	for i, v := range whole.Vulnerabilities {
		l, o := bill.Vulnerabilities[i], open.Statements[i]
		if l.ID != v.ID || l.Analysis.State != statuses[rank(v.Status)].analysis || o.Vulnerability.Name != v.name() || o.Status != v.Status || o.Justification != v.Justification {
			t.Errorf("%s is %s, in CycloneDX %s %s, in OpenVEX %s %s", v.ID, v.Status, l.ID, l.Analysis.State, o.Vulnerability.Name, o.Status)
		}
		if (o.Action != "") != (v.Status == affected) || (o.Impact != "") != (v.Status == notAffected) {
			t.Errorf("%s is %s, with the action %q and the impact %q", v.ID, v.Status, o.Action, o.Impact)
		}
		if len(l.Ratings) != 0 != (v.Severity.Status == "rated") {
			t.Errorf("%s is %s, with %d ratings", v.ID, v.Severity.Status, len(l.Ratings))
		}
	}
	if got := bill.Metadata.Properties[2]; got.Value != "govulncheck 1.11.0, Go 1.27.4, 4 modules: 1 advisory; not covered: golang.org/fips140 v0.0.7-0123abcd" {
		t.Errorf("the scan of Caddy in CycloneDX is %v", got)
	}
	first := bill.Vulnerabilities[0]
	if got := fmt.Sprint(first.Ratings, first.Affects, first.Workaround); got != "[{{GitHub_M https://www.cve.org/CVERecord?id=CVE-0000-0001} 8.7 high CVSSv4 CVSS:4.0/AV:N/AC:L}] [{Alpine/libssl3} {Alpine/openssl}]Restrict access." {
		t.Errorf("the first advisory in CycloneDX is %s", got)
	}
	if got := open.Statements[0].Products[0].Subcomponents; len(got) != 2 || got[0].ID != "pkg:apk/alpine/libssl3@3.5.10-r0?arch=x86_64&distro=alpine-3.25.1&upstream=openssl" {
		t.Errorf("the first statement of OpenVEX is about %v", got)
	}
}

func TestNothingFoundIsSaid(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.files["source.json"] = configSource + modulesOf
	s.files["binary.json"] = configBinary + modulesOf
	s.files["caddy.json"] = configSource + caddyModules
	s.answer, s.judged = `{"results":[{"vulns":[{"id":"ALPINE-CVE-0000-0009"}]},{},{},{}]}`, "[]"
	s.run()
	if body := s.left("assessment.md"); !strings.HasPrefix(body, "**No known vulnerabilities detected**\n") || strings.Contains(body, "####") && !strings.Contains(body, "#### Scan coverage") {
		t.Errorf("want no known vulnerabilities, and the coverage:\n%s", body)
	}
	if body := s.left("notice.md"); body != "" {
		t.Errorf("a notice without a reason:\n%s", body)
	}
	contains(t, "the bill of materials", s.left("belvedere-v1.2.3.cdx.json"), `"vulnerabilities": []`)
	contains(t, "the assessment", s.left("belvedere-v1.2.3.security.json"), `"vulnerabilities": []`)
	// OpenVEX requires a statement.
	if _, err := os.Stat(filepath.Join(s.folder, "belvedere-v1.2.3.openvex.json")); !os.IsNotExist(err) {
		t.Errorf("an OpenVEX document without a statement: %v", err)
	}
}

// A component that was not scanned is reported as that, with what was known
// of it before, and without the reason, which can name the lab's addresses.
func TestIncompleteScanIsReported(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.files["caddy.json"] = ""
	s.answer = ""
	out := s.run()
	contains(t, "the output", out, "Caddy: NOT SCANNED: it has no configuration message\n", "Alpine Linux packages: NOT SCANNED: OSV answered 503")
	contains(t, "the notice", s.left("notice.md"), "> **Security assessment incomplete**\n>\n> Not scanned: Caddy, Alpine Linux packages. The absence of findings")
	body := s.left("assessment.md")
	contains(t, "the report", body, "| Caddy | **Not scanned** | - | - | - | - |\n", "| Alpine Linux packages | **Not scanned** | - | - | - | - |\n",
		"| **Total** | **Not scanned** |", "| Detection level | Not scanned |\n", " | Caddy | - | Not scanned | Unavailable | It is not used. |\n")
	bill := s.left("belvedere-v1.2.3.cdx.json")
	contains(t, "the bill of materials", bill, `"value": "Not scanned"`, `"purl": "pkg:apk/alpine/libssl3@3.5.10-r0?arch=x86_64`)
	contains(t, "the assessment", s.left("belvedere-v1.2.3.security.json"), `"complete": false`, `"detection": "Not scanned"`)
	for name, text := range map[string]string{"report": body, "bill of materials": bill, "assessment": s.left("belvedere-v1.2.3.security.json"), "OpenVEX document": s.left("belvedere-v1.2.3.openvex.json")} {
		if strings.Contains(text, "503") || strings.Contains(text, "configuration message") {
			t.Errorf("the %s gives the reason:\n%s", name, text)
		}
		// "Not scanned" says it of all of Caddy.
		if strings.Contains(strings.ToLower(text), "not covered") || strings.Contains(text, "notCovered") {
			t.Errorf("the %s names a module of the unscanned Caddy that the scan does not cover:\n%s", name, text)
		}
		// Which version a kiosk has is not known, so a tool is told nothing.
		if name != "report" && name != "assessment" && strings.Contains(text, "GO-0000-0009") {
			t.Errorf("the %s has an advisory of a component that was not scanned:\n%s", name, text)
		}
	}
}

// Caddy is built again for its scan, so a scan of other modules than the
// kiosk's, or of a source that makes another file, says nothing about the
// kiosk's.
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
			contains(t, "the output", s.run(), "Caddy: NOT SCANNED: built again it "+test.want)
		})
	}
	t.Run("replaced on the kiosk", func(t *testing.T) {
		t.Parallel()
		s := newScene(t)
		s.files["kiosk.txt"] = strings.Replace(kiosk, "v0.0.3+incompatible\t\n", "v0.0.3+incompatible\t\n=>\texample.com/fork\tv0.0.9\t\n", 1)
		contains(t, "the output", s.run(), "Caddy: NOT SCANNED: built again it has example.com/Used")
	})
	t.Run("another file", func(t *testing.T) {
		t.Parallel()
		s := newScene(t)
		s.files["caddy.sha256"] = "20616f34\n"
		contains(t, "the output", s.run(), `Caddy: NOT SCANNED: built again it is another file than the kiosk's, with the SHA-256 "20616f34"`)
	})
	t.Run("no file", func(t *testing.T) {
		t.Parallel()
		s := newScene(t)
		delete(s.files, "caddy.sha256")
		contains(t, "the output", s.run(), "Caddy: NOT SCANNED: it was not built again: ")
	})
	t.Run("no digest on the kiosk", func(t *testing.T) {
		t.Parallel()
		s := newScene(t)
		s.files["kiosk.txt"] = strings.Replace(kiosk, "/usr/local/bin/caddy", "/opt/caddy", 1)
		contains(t, "the output", s.run(), "Caddy: NOT SCANNED: the kiosk's list does not have its digest")
	})
}

// A kiosk runs Alpine's Caddy until it has built its own. The builder cannot
// make that file, so its modules decide.
func TestAlpinesCaddyIsComparedByItsModules(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.files["kiosk.txt"] = strings.NewReplacer("/usr/local/bin/caddy", "/usr/sbin/caddy", "build\tGOFIPS140=v0.0.7-0123abcd\n", "").Replace(kiosk)
	s.files["caddy.sha256"] = "20616f34\n"
	contains(t, "the output", s.run(), "Caddy: govulncheck 1.11.0, Go 1.27.4, 4 modules: 1 advisory\n")
	bill := s.left("belvedere-v1.2.3.cdx.json")
	contains(t, "the bill of materials", bill, `"content": "f3328aa48328c4d730f37fbb70f0ece18c4fc0dbf2296c1826120d703a597f3a"`)
	if said := bill + s.left("assessment.md"); strings.Contains(said, "fips140") {
		t.Errorf("the bill of materials or the report names a cryptographic module that Alpine's Caddy does not have:\n%s", said)
	}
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
		"an unreadable date":          {[]string{strings.Replace(configSource, "2027-01-12T10:00:00Z", "January", 1), modulesOf}, "cannot be read"},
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
			if !strings.HasPrefix(line, "Application source: NOT SCANNED: ") || !strings.Contains(line, test.want) {
				t.Errorf("the output begins with %q, want NOT SCANNED with the reason %q", line, test.want)
			}
			contains(t, "the report", s.left("assessment.md"), "| Application source | **Not scanned** |")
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
		"a list without packages":             {"listed 2027-01-12T10:00:00Z\nAlpine 3.25.1\n", "{}", "no Alpine release or no package"},
		"a list without a release":            {strings.Replace(kiosk, "Alpine 3", "Other 3", 1), "{}", "no Alpine release or no package"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t)
			s.files["kiosk.txt"], s.answer = test.list, test.answer
			out := s.run()
			_, line, _ := strings.Cut(out, "Alpine Linux packages: NOT SCANNED: ")
			if line, _, _ = strings.Cut(line, "\n"); !strings.Contains(line, test.want) {
				t.Errorf("the reason is %q, want %q:\n%s", line, test.want, out)
			}
		})
	}
}

// Without the place for the assessment, or with a dataset that says less
// than a reader is owed, nothing is written.
func TestUnusableRepositoryFails(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct{ page, old, new, want string }{
		"no place":                   {"# Security\n", "", "", "no place for the assessment"},
		"no end":                     {"# Security\n" + begin, "", "", "no place for the assessment"},
		"no JSON":                    {page, "[", "", "cannot unmarshal"},
		"more than one list":         {page, "]", "] []", "something follows the list"},
		"a field nobody knows":       {page, `"impact"`, `"imapct"`, "unknown field"},
		"a component nobody knows":   {page, `"Belvedere"`, `"Belveder"`, "no component"},
		"a status nobody knows":      {page, `"fixed"`, `"resolved"`, `the status "resolved"`},
		"no date":                    {page, `"2027-01-10","title":"An old`, `"soon","title":"An old`, "no date"},
		"affected, no mitigation":    {page, "Restrict access.", "", "every text"},
		"affected and justified":     {page, `"title":"A title"`, `"title":"A title","justification":"vulnerable_code_not_present"`, "no justification"},
		"no justification":           {page, `"justification":"vulnerable_code_not_present",`, "", "a justification of OpenVEX"},
		"a justification of its own": {page, `"vulnerable_code_not_present"`, `"harmless"`, "a justification of OpenVEX"},
		"no detection level":         {page, `"detection":"Module dependency",`, "", "the detection level"},
		"a level nobody knows":       {page, `"Module dependency"`, `"Not detected"`, "the detection level"},
		"no statement":               {page, "It is not used.", "", "a statement"},
		"fixed, no statement":        {page, "Corrected in 0.0.3.", "", "a statement"},
		"a table's bar":              {page, "It is not used.", "It is | not used.", "vertical bar"},
		"recorded twice":             {page, `"GO-0000-0007"`, `"GO-0000-0009"`, "recorded twice"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t)
			s.page, s.judged = test.page, strings.Replace(judged, test.old, test.new, 1)
			if _, err := s.try(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Errorf("error %v, want one with %q", err, test.want)
			}
			if _, err := os.Stat(filepath.Join(s.folder, "assessment.md")); !os.IsNotExist(err) {
				t.Errorf("a report was written: %v", err)
			}
		})
	}
}

// An advisory that comes back after its fix needs a new judgment.
func TestFixedAdvisoryFoundAgainIsUnderInvestigation(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.judged = strings.Replace(judged, "GO-0000-0008", "GO-0000-0001", 1)
	s.run()
	var whole assessment
	s.read("security", &whole)
	for _, v := range whole.Vulnerabilities {
		if v.ID == "GO-0000-0001" && v.Status != underStudy {
			t.Errorf("GO-0000-0001 in %s is %s", v.Component, v.Status)
		}
	}
}

// A judgment holds for what it was made from: not once the scan comes closer
// to the vulnerable code, and only to be read again once the advisory was
// changed.
func TestAssessmentIsNotCarriedToAnotherFinding(t *testing.T) {
	t.Parallel()
	const closer = `GO-0000-0002 in Belvedere was not affected as "Package imported", and is now "Function present": assess it again` + "\n"
	const changed = "GO-0000-0002 in Belvedere was changed by its publisher on 2027-01-12, after the assessment of 2027-01-10: read it again\n"
	for name, test := range map[string]struct {
		detection, modified string
		status, note        string
	}{
		"the same level":               {"Function present", "2027-01-10T23:00:00Z", notAffected, ""},
		"a less close level":           {"Function reachable", "2027-01-10T23:00:00Z", notAffected, ""},
		"a closer level":               {"Package imported", "2027-01-10T23:00:00Z", underStudy, closer},
		"the advisory changed":         {"Function present", "2027-01-12T01:00:00Z", notAffected, changed},
		"closer, and also changed":     {"Package imported", "2027-01-12T01:00:00Z", underStudy, closer},
		"when it changed is not known": {"Function present", "", notAffected, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t)
			s.judged = strings.Replace(judged, "Function present", test.detection, 1)
			s.records = map[string]string{"/vulns/GO-0000-0002": `{"modified":"` + test.modified + `"}`}
			if test.modified == "" {
				s.records["/vulns/GO-0000-0002"] = "{}"
			}
			out := s.run()
			if strings.Contains(out, "GO-0000-0002 in Belvedere") != (test.note != "") || !strings.Contains(out, test.note) {
				t.Errorf("want the note %q:\n%s", test.note, out)
			}
			var whole assessment
			s.read("security", &whole)
			for _, v := range whole.Vulnerabilities {
				if v.ID == "GO-0000-0002" && (v.Status != test.status || (v.Statement == "") != (test.status == underStudy)) {
					t.Errorf("it is published as %s with the statement %q, want %s", v.Status, v.Statement, test.status)
				}
			}
		})
	}
}

// Which day's packages were scanned must be known, and none from the future.
func TestInventoryWithoutItsTimeIsRefused(t *testing.T) {
	t.Parallel()
	for name, line := range map[string]string{
		"no time": "", "no date": "listed yesterday\n", "after the scan": "listed 2027-01-15T07:59:01Z\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := newScene(t)
			s.files["kiosk.txt"] = strings.Replace(kiosk, "listed 2027-01-12T10:00:00Z\n", line, 1)
			if _, err := s.try(); err == nil || !strings.Contains(err.Error(), "does not say when it was made") {
				t.Errorf("error %v, want the list refused", err)
			}
		})
	}
}

// The bill of materials names every part once, by its package URL.
func TestBillOfMaterialsNamesEveryPart(t *testing.T) {
	t.Parallel()
	s := newScene(t)
	s.run()
	var list document
	s.read("cdx", &list)
	if list.Format != "CycloneDX" || list.Spec != "1.6" || list.Metadata.Component.Version != "v1.2.3" || list.Metadata.Timestamp != "2027-01-15T08:00:00Z" {
		t.Errorf("the head is %+v, want CycloneDX 1.6 for v1.2.3 at the time of the run", list.Metadata)
	}
	purls, seen := map[string]string{}, 0
	var walk func([]component)
	walk = func(all []component) {
		for _, c := range all {
			seen++
			purls[c.Ref] = c.PURL
			if c.Ref == "Caddy" && (c.Version != "2.0.1" || len(c.Hashes) != 1 ||
				c.Hashes[0] != hash{"SHA-256", "f3328aa48328c4d730f37fbb70f0ece18c4fc0dbf2296c1826120d703a597f3a"}) {
				t.Errorf("Caddy has the version %q and the digests %v, want those of the kiosk's program", c.Version, c.Hashes)
			}
			walk(c.Components)
		}
	}
	walk(list.Components)
	for ref, want := range map[string]string{
		"Belvedere/example.com/used": "pkg:golang/example.com/used@v0.0.4",
		"Belvedere/stdlib":           "pkg:golang/std@1.27.5",
		"Caddy/example.com/Used":     "pkg:golang/example.com/used@v0.0.3+incompatible",
		"Caddy/stdlib":               "pkg:golang/std@1.27.4",
		"Caddy/golang.org/fips140":   "pkg:golang/golang.org/fips140@v0.0.7-0123abcd",
		"Alpine/openssh-server":      "pkg:apk/alpine/openssh-server@10.6_p2-r0?arch=x86_64&distro=alpine-3.25.1&upstream=openssh",
	} {
		if purls[ref] != want {
			t.Errorf("%s has the package URL %q, want %q", ref, purls[ref], want)
		}
	}
	if seen != len(purls) || purls["Belvedere/example.com/earlier"] != "" {
		t.Errorf("%d components under %d names, want each name once and none from the kiosk's own build", seen, len(purls))
	}
	// An advisory names a part by the same reference and the same package
	// URL. Only a module that no package comes from is in no program.
	var whole assessment
	s.read("security", &whole)
	for i, v := range whole.Vulnerabilities {
		for j, on := range v.Dependencies {
			ref := list.Vulnerabilities[i].Affects[j].Ref
			if purls[ref] != on.PURL && ref != "Belvedere/example.com/unused" {
				t.Errorf("%s is about %s, which is %q in the list, and %q in the assessment", v.ID, ref, purls[ref], on.PURL)
			}
		}
	}
}

// The repository's own dataset and page can be used.
func TestRepositoryCanBeRead(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../../security/assessments.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readRecords(body); err != nil {
		t.Error(err)
	}
	if body, err = os.ReadFile("../../../SECURITY.md"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := split(string(body)); err != nil {
		t.Error(err)
	}
}

// An age reads as a person writes it: one day, not "1 days".
func TestAgeOfOneDayIsSingular(t *testing.T) {
	t.Parallel()
	scanned := time.Date(2027, 1, 15, 9, 0, 0, 0, time.UTC)
	for days, want := range map[int]string{
		0: "January 15, 2027 (0 days before the scan)",
		1: "January 14, 2027 (1 day before the scan)",
		3: "January 12, 2027 (3 days before the scan)",
	} {
		if got := dated(scanned.AddDate(0, 0, -days), scanned); got != want {
			t.Errorf("the age of what is %d days old: %q, want %q", days, got, want)
		}
	}
}
