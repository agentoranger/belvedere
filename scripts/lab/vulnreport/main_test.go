package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The messages of a report, as govulncheck v1.11.0 writes them. Every
// advisory and module here is made up.
const (
	configSource  = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.11.0","db":"https://vuln.go.dev","db_last_modified":"2027-01-12T10:00:00Z","go_version":"go1.27.5","scan_level":"symbol","scan_mode":"source"}}`
	configBinary  = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.11.0","db":"https://vuln.go.dev","db_last_modified":"2027-01-12T10:00:00Z","scan_level":"symbol","scan_mode":"binary"}}`
	configModules = `{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck","scanner_version":"v1.11.0","db":"https://vuln.go.dev","db_last_modified":"2027-01-12T10:00:00Z","scan_level":"module","scan_mode":"binary"}}`
	progress      = `{"progress":{"message":"Fetching vulnerabilities from the database..."}}`
	modules       = `{"SBOM":{"go_version":"go1.27.5","modules":[{"path":"example.com/kiosk"},{"path":"example.com/used","version":"v0.0.4"},{"path":"stdlib","version":"v1.27.5"}],"roots":["example.com/kiosk"]}}`
	text          = `{"osv":{"id":"GO-0000-0001","summary":"Made up","affected":[{"package":{"name":"example.com/unused"}}]}}`
	inModule      = `{"finding":{"osv":"GO-0000-0001","fixed_version":"v0.0.2","trace":[{"module":"example.com/unused","version":"v0.0.1"}]}}`
	inPackage     = `{"finding":{"osv":"GO-0000-0003","trace":[{"module":"example.com/used","version":"v0.0.4","package":"example.com/used/parse"}]}}`
	inFunction    = `{"finding":{"osv":"GO-0000-0002","fixed_version":"v0.0.5","trace":[{"module":"example.com/used","version":"v0.0.4","package":"example.com/used/parse","function":"Read","receiver":"*File"},{"module":"example.com/kiosk","package":"example.com/kiosk/internal/media","function":"Open"}]}}`
)

// report runs the command on a file with these lines.
func report(t *testing.T, mode string, lines ...string) (int, string) {
	t.Helper()
	name := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(name, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	status := run([]string{mode, name}, &stdout, &stderr)
	return status, stdout.String() + stderr.String()
}

func TestAdvisoryInAModuleOnlyIsClean(t *testing.T) {
	t.Parallel()
	status, out := report(t, "source", configSource, progress, modules, text, inModule)
	for _, want := range []string{
		"govulncheck v1.11.0 on the source: go1.27.5, 3 modules, advisory database of 2027-01-12T10:00:00Z\n",
		"advisories: 0 called, 0 imported, 1 required\n",
		"  required GO-0000-0001  example.com/unused v0.0.1, fixed in v0.0.2\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if status != exitClean {
		t.Errorf("status %d, want %d: no advisory is in a function that is called", status, exitClean)
	}
}

func TestNoFindingIsClean(t *testing.T) {
	t.Parallel()
	status, out := report(t, "source", configSource, progress, modules)
	if status != exitClean || !strings.Contains(out, "advisories: 0 called, 0 imported, 0 required\n") {
		t.Errorf("status %d, want %d with every count zero:\n%s", status, exitClean, out)
	}
}

func TestAdvisoryInACalledFunctionIsFound(t *testing.T) {
	t.Parallel()
	// The same advisory is also reported for its module and its package, as
	// govulncheck does; it counts once, at the closest level.
	module := strings.Replace(inModule, "GO-0000-0001", "GO-0000-0002", 1)
	module = strings.Replace(module, "example.com/unused", "example.com/used", 1)
	// Nor does a later finding in its package move it further away.
	later := strings.Replace(inPackage, "GO-0000-0003", "GO-0000-0002", 1)
	status, out := report(t, "source", configSource, modules, module, inFunction, inFunction, later, inPackage, inModule)
	for _, want := range []string{
		"advisories: 1 called, 1 imported, 1 required\n",
		"  called   GO-0000-0002  example.com/used v0.0.1, fixed in v0.0.2: example.com/used/parse.*File.Read\n",
		"  imported GO-0000-0003  example.com/used v0.0.4, no fixed version\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if status != exitFound {
		t.Errorf("status %d, want %d", status, exitFound)
	}
	// The closest advisory comes first.
	if strings.Index(out, "GO-0000-0002") > strings.Index(out, "GO-0000-0003") || strings.Index(out, "GO-0000-0003") > strings.Index(out, "GO-0000-0001  ") {
		t.Errorf("the advisories are not listed the closest first:\n%s", out)
	}
}

func TestBinaryReportNamesFunctionsAsPresent(t *testing.T) {
	t.Parallel()
	status, out := report(t, "binary", configBinary, modules, inFunction, inModule)
	if status != exitFound || !strings.Contains(out, "on the binary: go1.27.5") || !strings.Contains(out, "advisories: 1 present, 0 imported, 1 required\n") {
		t.Errorf("status %d, want %d and one advisory present:\n%s", status, exitFound, out)
	}
}

// A binary without a symbol table is read by its list of modules: the scan
// names no function, so no advisory in it ends the command with a finding.
func TestModulesReportListsABinaryByItsModules(t *testing.T) {
	t.Parallel()
	status, out := report(t, "modules", configModules, modules, text, inModule)
	for _, want := range []string{
		"govulncheck v1.11.0 on the binary's modules: go1.27.5, 3 modules, advisory database of 2027-01-12T10:00:00Z\n",
		"advisories: 1 required\n",
		"  required GO-0000-0001  example.com/unused v0.0.1, fixed in v0.0.2\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the output lacks %q:\n%s", want, out)
		}
	}
	if status != exitClean {
		t.Errorf("status %d, want %d", status, exitClean)
	}
}

// Nothing is known from each of these, so none may pass as clean.
func TestReportThatIsNotWholeIsIncomplete(t *testing.T) {
	t.Parallel()
	levelModule := strings.Replace(configSource, `"scan_level":"symbol"`, `"scan_level":"module"`, 1)
	undated := strings.Replace(configSource, `"db_last_modified":"2027-01-12T10:00:00Z",`, "", 1)
	for name, test := range map[string]struct {
		mode  string
		lines []string
		want  string
	}{
		"an empty file":               {"source", nil, "no configuration message"},
		"progress only":               {"source", []string{progress}, "no configuration message"},
		"cut within a message":        {"source", []string{configSource, modules, inModule[:40]}, "a message cannot be read"},
		"no JSON":                     {"source", []string{"govulncheck: loading packages: exit status 1"}, "a message cannot be read"},
		"a scan of the binary":        {"source", []string{configBinary, modules}, `in mode "binary"`},
		"a scan of the source":        {"binary", []string{configSource, modules}, `in mode "source"`},
		"a scan of modules only":      {"source", []string{levelModule, modules}, `at the "module" level, not at the "symbol" level`},
		"modules only, of a binary":   {"binary", []string{configModules, modules}, `at the "module" level, not at the "symbol" level`},
		"functions, for modules":      {"modules", []string{configBinary, modules}, `at the "symbol" level, not at the "module" level`},
		"the source, for modules":     {"modules", []string{levelModule, modules}, `in mode "source"`},
		"no date of the database":     {"source", []string{undated, modules}, "how old the advisory database was"},
		"no list of modules":          {"source", []string{configSource, inModule}, "does not list the Go version"},
		"a list without modules":      {"source", []string{configSource, `{"SBOM":{"go_version":"go1.27.5"}}`}, "does not list the Go version"},
		"a list without Go version":   {"source", []string{configSource, `{"SBOM":{"modules":[{"path":"example.com/kiosk"}]}}`}, "does not list the Go version"},
		"a finding without a trace":   {"source", []string{configSource, modules, `{"finding":{"osv":"GO-0000-0001"}}`}, "names no advisory or no module"},
		"a finding without advisory":  {"source", []string{configSource, modules, `{"finding":{"trace":[{"module":"example.com/used"}]}}`}, "names no advisory or no module"},
		"a finding without module":    {"source", []string{configSource, modules, `{"finding":{"osv":"GO-0000-0001","trace":[{"package":"example.com/used/parse"}]}}`}, "names no advisory or no module"},
		"a finding of the wrong type": {"source", []string{configSource, modules, `{"finding":"none"}`}, "its finding message cannot be used"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			status, out := report(t, test.mode, test.lines...)
			if status != exitIncomplete || !strings.Contains(out, test.want) || strings.Contains(out, "advisories:") {
				t.Errorf("status %d, want %d, the reason %q and no count:\n%s", status, exitIncomplete, test.want, out)
			}
		})
	}
}

func TestWrongArgumentsAreIncomplete(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{nil, {"source"}, {"modules"}, {"image", "report.json"}, {"source", "a", "b"}} {
		var stdout, stderr bytes.Buffer
		if status := run(args, &stdout, &stderr); status != exitIncomplete || !strings.Contains(stderr.String(), "usage:") {
			t.Errorf("arguments %q: status %d and %q, want %d and the usage", args, status, stderr.String(), exitIncomplete)
		}
	}
	var stdout, stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "none.json")
	if status := run([]string{"source", missing}, &stdout, &stderr); status != exitIncomplete || stdout.Len() != 0 {
		t.Errorf("a file that is not there: status %d and output %q, want %d and none", status, stdout.String(), exitIncomplete)
	}
}
