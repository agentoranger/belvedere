// Command vulnreport writes what is known of the published advisories for
// everything a kiosk runs. scripts/lab/advisories runs it in the builder.
//
//	vulnreport FOLDER VERSION
//
// FOLDER holds what scripts/lab/advisories-builder.sh left there: three
// reports that govulncheck wrote with `-format json` (source.json and
// binary.json of the service, caddy.json of Caddy built again from its
// modules), the service's build information (build.txt), and a kiosk's list
// of what it runs (kiosk.txt). Alpine's packages are looked up in OSV
// (packages.go).
//
// It writes three files into FOLDER: advisories.md, the table; SECURITY.md,
// the repository's own with that table in place of its last one (table.go);
// and parts.cdx.json, the parts of VERSION with the same advisories, for
// tools (parts.go). It prints the scans and each advisory with the
// functions found, for whoever assesses it.
//
// Of a scan without a whole result it says NOT SCANNED: nothing is known
// then, which is not the same as nothing found. Advisories gate nothing, so
// the exit status is 1 only when the files cannot be written.
package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: vulnreport FOLDER VERSION")
		os.Exit(1)
	}
	if err := run(os.Args[1], os.Args[2], "SECURITY.md", osv, time.Now(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "vulnreport:", err)
		os.Exit(1)
	}
}

// The parts of a kiosk that advisories are listed under.
const (
	partService = "Belvedere"
	partCaddy   = "Caddy"
	partAlpine  = "Alpine"
)

// How close an advisory comes, the closest last: a module is required, one
// of its packages is imported, a function with the flaw is in the binary, or
// something calls that function. For an Alpine package only the version is
// compared.
const (
	required = iota
	imported
	present
	called
	installed
)

var levels = [...]string{"required", "imported", "present", "called", "installed"}

// place is a module or a package at a version that an advisory names, and
// the version that fixes it, if there is one.
type place struct{ name, version, fixed string }

// advisory is one advisory in one part.
type advisory struct {
	id, part, summary string
	aliases           []string
	level             int
	places            []place
	functions         []string
}

// result is what one scan found. known describes the scan and the data it
// used; err says why nothing is known instead.
type result struct {
	part, of, known string
	found           []advisory
	err             error
}

// run is the command, with OSV's address and the time as the tests set them.
func run(folder, version, document, address string, now time.Time, stdout io.Writer) error {
	kiosk, err := os.ReadFile(filepath.Join(folder, "kiosk.txt"))
	if err != nil {
		return err
	}
	build, err := os.ReadFile(filepath.Join(folder, "build.txt"))
	if err != nil {
		return err
	}
	text, err := os.ReadFile(document)
	if err != nil {
		return err
	}
	parts := inventory(string(kiosk), string(build))
	results := []result{
		scanned(folder, "source", "the source", partService, nil),
		scanned(folder, "binary", "the build", partService, nil),
		scanned(folder, "caddy", "Caddy", partCaddy, parts.caddy),
		lookup(parts, address),
	}
	for _, r := range results {
		if r.err != nil {
			fmt.Fprintf(stdout, "NOT SCANNED: %s: %v\n", r.of, r.err)
			continue
		}
		fmt.Fprintf(stdout, "%s: %s: %d advisories\n", r.of, r.known, len(r.found))
	}
	found := merged(results)
	for _, a := range found {
		fmt.Fprintf(stdout, "  %-9s %s  %s: %s", levels[a.level], a.id, a.part, places(a.places))
		if len(a.functions) > 0 {
			fmt.Fprintf(stdout, ": %s", strings.Join(a.functions, ", "))
		}
		fmt.Fprintln(stdout)
	}
	before, old, after, err := split(string(text))
	if err != nil {
		return fmt.Errorf("%s: %w", document, err)
	}
	table := write(results, assessed(found, rows(old), results), now)
	parted, err := partsList(parts, results, assessed(found, rows(old), nil), version, now)
	if err != nil {
		return err
	}
	for name, body := range map[string]string{
		"advisories.md": table, "SECURITY.md": before + table + after, "parts.cdx.json": string(parted),
	} {
		if err := os.WriteFile(filepath.Join(folder, name), []byte(body), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// merged puts the findings of every scan into one list, each advisory once
// for each part, at the closest level any scan saw.
func merged(results []result) []advisory {
	var all []advisory
	for _, r := range results {
		for _, a := range r.found {
			i := slices.IndexFunc(all, func(b advisory) bool { return b.id == a.id && b.part == a.part })
			if i < 0 {
				all = append(all, a)
				continue
			}
			all[i].level = max(all[i].level, a.level)
			all[i].functions = union(all[i].functions, a.functions)
			all[i].places = union(all[i].places, a.places)
		}
	}
	slices.SortFunc(all, func(a, b advisory) int {
		return cmp.Or(cmp.Compare(b.level, a.level), cmp.Compare(a.part, b.part), cmp.Compare(a.id, b.id))
	})
	return all
}

func union[T comparable](a, b []T) []T {
	for _, v := range b {
		if !slices.Contains(a, v) {
			a = append(a, v)
		}
	}
	return a
}

// The messages of a report. The first frame of a finding's trace is the
// place itself, and how much of it is named says how close the advisory
// comes.
type (
	config struct {
		Scanner    string `json:"scanner_name"`
		Version    string `json:"scanner_version"`
		DBModified string `json:"db_last_modified"`
		Level      string `json:"scan_level"`
		Mode       string `json:"scan_mode"`
	}
	sbom struct {
		Go      string `json:"go_version"`
		Modules []struct {
			Path    string `json:"path"`
			Version string `json:"version"`
		} `json:"modules"`
	}
	entry struct {
		ID      string   `json:"id"`
		Summary string   `json:"summary"`
		Aliases []string `json:"aliases"`
	}
	finding struct {
		OSV   string `json:"osv"`
		Fixed string `json:"fixed_version"`
		Trace []struct {
			Module   string `json:"module"`
			Version  string `json:"version"`
			Package  string `json:"package"`
			Function string `json:"function"`
			Receiver string `json:"receiver"`
		} `json:"trace"`
	}
)

// scanned reads the report NAME.json. A report made from other modules than
// those in want, where it is given, says nothing about what is installed.
func scanned(folder, name, of, part string, want []place) result {
	r := result{part: part, of: of}
	file, err := os.Open(filepath.Join(folder, name+".json"))
	if err != nil {
		r.err = err
		return r
	}
	defer file.Close()
	mode, closest := "source", called
	if name == "binary" {
		// The scanner sees that a function is there, not that anything
		// calls it.
		mode, closest = "binary", present
	}
	cfg, list, found, err := read(file, mode)
	if err == nil && part == partCaddy {
		err = same(list, want)
	}
	if err != nil {
		r.err = err
		return r
	}
	for i := range found {
		found[i].part = part
		if found[i].level == called {
			found[i].level = closest
		}
	}
	day, _, _ := strings.Cut(cfg.DBModified, "T")
	r.known = fmt.Sprintf("%s %s, %s, %d modules, Go's advisory database of %s",
		cfg.Scanner, strings.TrimPrefix(cfg.Version, "v"), strings.Replace(list.Go, "go", "Go ", 1), len(list.Modules), day)
	r.found = found
	return r
}

// same returns an error unless the scanned program consists of exactly the
// modules in want, besides itself and the standard library.
func same(list sbom, want []place) error {
	left := map[string]string{}
	for _, m := range want {
		left[m.name] = m.version
	}
	if len(left) == 0 {
		return errors.New("the kiosk's list names no module of it")
	}
	for _, m := range list.Modules {
		if m.Version == "" || m.Path == "stdlib" {
			continue
		}
		if left[m.Path] != m.Version {
			return fmt.Errorf("built again it has %s %s, and the kiosk's %q", m.Path, m.Version, left[m.Path])
		}
		delete(left, m.Path)
	}
	for name := range left {
		return fmt.Errorf("built again it lacks %s, which the kiosk's has", name)
	}
	return nil
}

// read takes a report apart: the configuration, the list of what was
// scanned, and the advisories.
//
// A report is a stream of JSON messages without an end mark, and govulncheck
// writes it with exit status 0 whatever it found: its status says only that
// the scan ran, and an empty report says nothing. So a report counts only
// when it is whole as far as a reader can tell: every message is JSON, the
// configuration names the mode, the level and the date of the advisory
// database, and the list of scanned modules names the Go version. A stream
// cut between two messages reads like a whole one, which is why the caller
// empties the report of a scanner that failed.
func read(r io.Reader, mode string) (config, sbom, []advisory, error) {
	var (
		cfg   config
		list  sbom
		got   = map[string]bool{}
		texts = map[string]entry{}
		byID  = map[string]*advisory{}
		dec   = json.NewDecoder(r)
	)
	for {
		var message map[string]json.RawMessage
		if err := dec.Decode(&message); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return cfg, list, nil, fmt.Errorf("a message cannot be read: %w", err)
		}
		for kind, body := range message {
			var err error
			switch kind {
			case "config":
				err = json.Unmarshal(body, &cfg)
			case "SBOM":
				err = json.Unmarshal(body, &list)
			case "osv":
				var e entry
				err = json.Unmarshal(body, &e)
				texts[e.ID] = e
			case "finding":
				var f finding
				if err = json.Unmarshal(body, &f); err == nil {
					err = add(byID, f)
				}
			default:
				// Progress lines.
				continue
			}
			if err != nil {
				return cfg, list, nil, fmt.Errorf("its %s message cannot be used: %w", kind, err)
			}
			got[kind] = true
		}
	}
	switch {
	case !got["config"]:
		return cfg, list, nil, errors.New("it has no configuration message")
	case cfg.Mode != mode:
		return cfg, list, nil, fmt.Errorf("it is of a scan in mode %q", cfg.Mode)
	case cfg.Level != "symbol":
		return cfg, list, nil, fmt.Errorf("the scan is at the %q level, not at the \"symbol\" level", cfg.Level)
	case cfg.DBModified == "":
		return cfg, list, nil, errors.New("it does not say how old the advisory database was")
	case !got["SBOM"] || list.Go == "" || len(list.Modules) == 0:
		return cfg, list, nil, errors.New("it does not list the Go version and the modules that were scanned")
	}
	advisories := make([]advisory, 0, len(byID))
	for id, a := range byID {
		a.summary, a.aliases = texts[id].Summary, texts[id].Aliases
		slices.Sort(a.functions)
		slices.SortFunc(a.places, func(p, q place) int { return cmp.Compare(p.name, q.name) })
		advisories = append(advisories, *a)
	}
	slices.SortFunc(advisories, func(a, b advisory) int { return cmp.Compare(a.id, b.id) })
	return cfg, list, advisories, nil
}

// add counts a finding under its advisory, at the closest level any of the
// advisory's findings reaches.
func add(byID map[string]*advisory, f finding) error {
	if f.OSV == "" || len(f.Trace) == 0 || f.Trace[0].Module == "" {
		return errors.New("a finding names no advisory or no module")
	}
	at := f.Trace[0]
	a := byID[f.OSV]
	if a == nil {
		a = &advisory{id: f.OSV}
		byID[f.OSV] = a
	}
	a.places = union(a.places, []place{{at.Module, strings.TrimPrefix(at.Version, "v"), strings.TrimPrefix(f.Fixed, "v")}})
	switch {
	case at.Function != "":
		a.level = called
		function := at.Function
		if at.Receiver != "" {
			function = at.Receiver + "." + function
		}
		a.functions = union(a.functions, []string{at.Package + "." + function})
	case at.Package != "":
		a.level = max(a.level, imported)
	}
	return nil
}
