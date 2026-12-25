// Command vulnreport writes what is known of the published advisories for
// everything a kiosk runs. scripts/lab/advisories runs it in the builder.
//
//	vulnreport FOLDER VERSION
//
// FOLDER holds what scripts/lab/advisories-builder.sh left there: three
// reports that govulncheck wrote with `-format json` (source.json and
// binary.json of the service, caddy.json of the source of Caddy, put
// together again from what the kiosk's names), the digest of Caddy built
// from that source (caddy.sha256), the service's build information
// (build.txt), and a kiosk's list of what it runs (kiosk.txt). Alpine's
// packages are looked up in OSV (packages.go).
//
// It joins the findings with the maintainer's judgments in
// security/assessments.json (records.go) and the published severity ratings
// (severity.go) into one assessment, and writes everything from that into
// FOLDER:
//
//	belvedere-VERSION.security.json  the assessment itself
//	belvedere-VERSION.openvex.json   its statuses, for scanners (vex.go)
//	belvedere-VERSION.cdx.json       the software bill of materials (parts.go)
//	notice.md, assessment.md         its two parts of a release page (page.go)
//	SECURITY.md                      the repository's own, with it brought up to date
//
// It prints the scans, each advisory that is not settled, with the functions
// found for whoever assesses it, and which records to look at again.
//
// Of a scan without a whole result it says that the target was not scanned:
// nothing is known then, which is not the same as nothing found. Advisories
// gate nothing, so the exit status is 1 only when the files cannot be
// written, or the records cannot be used.
package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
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
	if err := run(os.Args[1], os.Args[2], ".", public, time.Now(), os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "vulnreport:", err)
		os.Exit(1)
	}
}

const repository = "https://github.com/agentoranger/belvedere"

// The components of a kiosk that advisories are listed under.
const (
	partService = "Belvedere"
	partCaddy   = "Caddy"
	partAlpine  = "Alpine Linux"
)

var components = []string{partService, partCaddy, partAlpine}

// The detection levels, the closest last: a module is required, one of its
// packages is imported, a function with the vulnerability is in the binary,
// or something calls that function, in whatever configuration. For an Alpine
// package only the version is compared.
const (
	required = iota
	imported
	present
	called
	installed
)

var levels = [...]string{"Module dependency", "Package imported", "Function present", "Function reachable", "Package installed"}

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

// scan describes a scan and the data it used, as it is published.
type scan struct {
	Target           string     `json:"target"`
	Component        string     `json:"component"`
	Complete         bool       `json:"complete"`
	Scanner          string     `json:"scanner,omitempty"`
	ScannerVersion   string     `json:"scannerVersion,omitempty"`
	Platform         string     `json:"platform,omitempty"`
	Inventory        int        `json:"inventory,omitempty"`
	InventoryType    string     `json:"inventoryType,omitempty"`
	InventoriedAt    *time.Time `json:"inventoriedAt,omitempty"`
	Database         string     `json:"database,omitempty"`
	DatabaseModified *time.Time `json:"databaseLastModified,omitempty"`
	Advisories       int        `json:"advisories"`
	NotCovered       string     `json:"notCovered,omitempty"`
}

func (s scan) scanner() string { return strings.TrimSpace(s.Scanner + " " + s.ScannerVersion) }

func (s scan) inventory() string { return fmt.Sprintf("%d %s", s.Inventory, s.InventoryType) }

// said is the scan in one line.
func (s scan) said() string {
	if !s.Complete {
		return notScanned
	}
	line := fmt.Sprintf("%s, %s, %s: %s", s.scanner(), s.Platform, s.inventory(), counted(s.Advisories))
	if s.NotCovered != "" {
		line += "; not covered: " + s.NotCovered
	}
	return line
}

// result is what one scan found; err says why nothing is known instead.
type result struct {
	scan  scan
	found []advisory
	err   error
}

// done completes a result, whose scan is described but for what it found.
func (r result) done(found []advisory) result {
	r.found, r.scan.Complete, r.scan.Advisories = found, true, len(found)
	return r
}

// fileName is the name of a release's file of one kind.
func fileName(version, kind string) string { return "belvedere-" + version + "." + kind + ".json" }

// run is the command on the repository in tree, with the databases and the
// time as the tests set them.
func run(folder, version, tree string, at addresses, now time.Time, stdout io.Writer) error {
	kiosk, err := os.ReadFile(filepath.Join(folder, "kiosk.txt"))
	if err != nil {
		return err
	}
	build, err := os.ReadFile(filepath.Join(folder, "build.txt"))
	if err != nil {
		return err
	}
	when, err := os.ReadFile(filepath.Join(folder, "scanned.txt"))
	if err != nil {
		return err
	}
	scannedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(when)))
	if err != nil {
		return err
	}
	document, err := os.ReadFile(filepath.Join(tree, "SECURITY.md"))
	if err != nil {
		return err
	}
	before, _, after, err := split(string(document))
	if err != nil {
		return fmt.Errorf("SECURITY.md: %w", err)
	}
	judged, err := os.ReadFile(filepath.Join(tree, "security/assessments.json"))
	if err != nil {
		return err
	}
	records, err := readRecords(judged)
	if err != nil {
		return fmt.Errorf("security/assessments.json: %w", err)
	}

	parts := inventory(string(kiosk), string(build))
	// Without its time nobody could tell which day's packages were scanned.
	if parts.listed.IsZero() || parts.listed.After(scannedAt) {
		return errors.New("kiosk.txt does not say when it was made, or was made after the scan")
	}
	results := []result{
		scanned(folder, "source", "Application source", partService, nil),
		scanned(folder, "binary", "Application binary", partService, nil),
		scanned(folder, "caddy", "Caddy", partCaddy, parts.sameCaddy),
		lookup(parts, at.osv+"querybatch"),
	}
	for i := range results {
		r := &results[i]
		if r.scan.Component != partService {
			r.scan.InventoriedAt = &parts.listed
		}
		if r.err != nil {
			fmt.Fprintf(stdout, "%s: NOT SCANNED: %v\n", r.scan.Target, r.err)
			continue
		}
		if r.scan.Component == partCaddy && parts.caddyCrypto != "" {
			r.scan.NotCovered = cryptoModule + " " + parts.caddyCrypto
		}
		fmt.Fprintf(stdout, "%s: %s\n", r.scan.Target, r.scan.said())
	}
	fmt.Fprintf(stdout, "Caddy and Alpine's packages are those of a kiosk on %s\n", dated(parts.listed, scannedAt))
	asked := merged(results)
	for _, r := range records {
		asked = append(asked, advisory{id: r.ID})
	}
	about, trouble := details(at, asked)
	for _, err := range trouble {
		fmt.Fprintf(stdout, "severity unavailable: %v\n", err)
	}
	a, notes := assess(parts, results, records, about, assessment{
		Schema:        "https://raw.githubusercontent.com/agentoranger/belvedere/main/security/assessment.schema.json",
		SchemaVersion: "1.0",
		Product:       product{"Belvedere", version, "pkg:github/agentoranger/belvedere@" + url.PathEscape(version), repository},
		ScannedAt:     scannedAt.UTC(), GeneratedAt: now.UTC().Truncate(time.Second),
	})
	for _, v := range a.Vulnerabilities {
		if v.Status == notAffected {
			continue
		}
		fmt.Fprintf(stdout, "  %-19s  %-18s  %s  %s: %s", v.Status, v.Detection, v.name(), v.Component, strings.ReplaceAll(v.on(), "<br>", ", "))
		if v.Status == underStudy && len(v.Functions) > 0 {
			fmt.Fprintf(stdout, ": %s", strings.Join(v.Functions, ", "))
		}
		fmt.Fprintln(stdout)
	}
	fmt.Fprintf(stdout, "  %d not affected, as assessed; %s has every advisory with its functions\n", len(a.with(notAffected)), fileName(version, "security"))
	for _, note := range notes {
		fmt.Fprintln(stdout, note)
	}

	whole, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	materials, err := partsList(parts, a)
	if err != nil {
		return err
	}
	statements, err := vex(a)
	if err != nil {
		return err
	}
	text := report(a)
	for name, body := range map[string]string{
		"notice.md": notice(a), "assessment.md": text, "SECURITY.md": before + text + after,
		fileName(version, "security"): string(whole) + "\n",
		fileName(version, "cdx"):      string(materials),
		fileName(version, "openvex"):  string(statements),
	} {
		if body == "" && name != "notice.md" {
			continue
		}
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

// scanned reads the report NAME.json. One about which the check, where it is
// given, returns an error says nothing about what is installed.
func scanned(folder, name, target, part string, check func(sbom, string) error) result {
	r := result{scan: scan{Target: target, Component: part}}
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
	if err == nil && check != nil {
		err = check(list, folder)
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
	modified, err := time.Parse(time.RFC3339, cfg.DBModified)
	if err != nil {
		r.err = errors.New("the date of its advisory database cannot be read")
		return r
	}
	r.scan.Scanner, r.scan.ScannerVersion = cfg.Scanner, strings.TrimPrefix(cfg.Version, "v")
	r.scan.Platform = strings.Replace(list.Go, "go", "Go ", 1)
	r.scan.Inventory, r.scan.InventoryType = len(list.Modules), "modules"
	r.scan.Database, r.scan.DatabaseModified = "Go Vulnerability Database", &modified
	return r.done(found)
}

// sameCaddy returns an error unless the source that was scanned is that of
// the kiosk's Caddy. It has exactly the same modules, besides itself and the
// standard library, and the builder, which left the digest in the folder,
// made the kiosk's file from it. Alpine's build cannot be made in the builder:
// of that, which a kiosk runs until it has built its own, only the modules
// are compared.
func (p parts) sameCaddy(list sbom, folder string) error {
	left := map[string]string{}
	for _, m := range p.caddy {
		left[m.name] = m.version
	}
	if len(left) == 0 {
		return errors.New("the kiosk's list names no module of it")
	}
	if p.caddyHash == "" {
		return errors.New("the kiosk's list does not have its digest")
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
	if !p.caddyBuilt {
		return nil
	}
	again, err := os.ReadFile(filepath.Join(folder, "caddy.sha256"))
	if err != nil {
		return fmt.Errorf("it was not built again: %w", err)
	}
	if digest := strings.TrimSpace(string(again)); digest != p.caddyHash {
		return fmt.Errorf("built again it is another file than the kiosk's, with the SHA-256 %q", digest)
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
