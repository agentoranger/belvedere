// Command vulnreport says which published advisories apply to a part of the
// stack. `scripts/check.sh` runs it on the source and on the built binary,
// and the end-to-end run on a kiosk's Caddy and its Alpine packages; what it
// prints is kept with the run's records.
//
//	vulnreport SCAN FILE
//
// With source, binary or modules (a binary read by its list of modules
// alone), FILE is the report of that scan, which govulncheck wrote with
// `-format json`. With packages, FILE is a kiosk's list of what it runs, and
// the advisories come from OSV (packages.go).
//
// A report is a stream of JSON messages without an end mark, and govulncheck
// writes it with exit status 0 whatever it found: its status says only that
// the scan ran, and an empty report says nothing. So a report counts only
// when it is whole as far as a reader can tell: every message is JSON, the
// scanner's configuration names the mode and the level of SCAN and the date
// of the advisory database, and the list of scanned modules names the Go version.
// A stream cut between two messages reads like a whole one, which is why the
// caller empties the report of a scanner that failed.
//
// It prints the scanner, the Go version and the database's date, how many
// advisories come how close (in a function that is called, or for a binary
// is in it; in a package that is imported; in a module that is required),
// and a line for each advisory.
//
// Of a scan without a whole result it prints NOT SCANNED and the reason:
// nothing is known then, which is not the same as nothing found. No
// advisory and no missing scan gates a release, so the exit status is 0 for
// each of these, and 1 only for wrong arguments.
//
// It cannot tell that a binary was stripped: govulncheck then reports every
// function of every advisory in the binary's modules as present. So binary
// is for a build that has its symbol table, and modules for one without, such
// as a distribution's: stripping leaves the list of modules.
package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// How close an advisory comes, the closest last.
const (
	required = iota
	imported
	called
)

// scan is one kind of report: the mode and the level its configuration must
// name, what it is a scan of, and the words for how close an advisory comes.
// In a binary the scanner sees that a function is there, not that anything
// calls it.
type scan struct {
	mode, level, of string
	closeness       [3]string
}

var scans = map[string]scan{
	"source":  {"source", "symbol", "the source", [3]string{"required", "imported", "called"}},
	"binary":  {"binary", "symbol", "the binary", [3]string{"required", "imported", "present"}},
	"modules": {"binary", "module", "the binary's modules", [3]string{"required", "imported", "present"}},
}

// config is the scanner's first message.
type config struct {
	Scanner    string `json:"scanner_name"`
	Version    string `json:"scanner_version"`
	DBModified string `json:"db_last_modified"`
	Level      string `json:"scan_level"`
	Mode       string `json:"scan_mode"`
}

// sbom is the message that lists what was scanned.
type sbom struct {
	Go      string `json:"go_version"`
	Modules []struct {
		Path string `json:"path"`
	} `json:"modules"`
}

// finding is one place an advisory applies to. The first frame of its
// trace is the place itself, and how much of it is named says how close the
// advisory comes.
type finding struct {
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

// advisory is the findings of one advisory in one module.
type advisory struct {
	id, module, version, fixed string
	level                      int
	functions                  []string
}

// run is the command with its arguments and outputs, so that the tests can
// call it.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] != "packages" && scans[args[0]] == (scan{}) {
		fmt.Fprintln(stderr, "usage: vulnreport source|binary|modules|packages FILE")
		return 1
	}
	file, err := os.Open(args[1])
	if err == nil {
		defer file.Close()
	}
	of, tell := scans[args[0]].of, reported
	if args[0] == "packages" {
		of, tell = "the packages", installed
	}
	if err == nil {
		err = tell(file, args[0], stdout)
	}
	if err != nil {
		fmt.Fprintf(stdout, "NOT SCANNED: %s: %v\n", of, err)
	}
	return 0
}

// reported prints what a report of govulncheck shows, or returns what keeps
// it from being whole.
func reported(file io.Reader, name string, stdout io.Writer) error {
	kind := scans[name]
	cfg, list, advisories, err := read(file, kind)
	if err != nil {
		return err
	}
	names := kind.closeness
	var count [3]int
	for _, a := range advisories {
		count[a.level]++
	}
	fmt.Fprintf(stdout, "%s %s on %s: %s, %d modules, advisory database of %s\n",
		cfg.Scanner, cfg.Version, kind.of, list.Go, len(list.Modules), cfg.DBModified)
	if kind.level == "module" {
		// Nothing closer than a module can be in such a report.
		fmt.Fprintf(stdout, "advisories: %d %s\n", len(advisories), names[required])
	} else {
		fmt.Fprintf(stdout, "advisories: %d %s, %d %s, %d %s\n",
			count[called], names[called], count[imported], names[imported], count[required], names[required])
	}
	for _, a := range advisories {
		fixed := "no fixed version"
		if a.fixed != "" {
			fixed = "fixed in " + a.fixed
		}
		line := fmt.Sprintf("  %-8s %s  %s %s, %s", names[a.level], a.id, a.module, a.version, fixed)
		if len(a.functions) > 0 {
			line += ": " + strings.Join(a.functions, ", ")
		}
		fmt.Fprintln(stdout, line)
	}
	return nil
}

// read takes a report apart: the configuration, the list of what was
// scanned, and the advisories, the closest first. An error says what keeps
// the report from being whole.
func read(r io.Reader, kind scan) (config, sbom, []advisory, error) {
	var (
		cfg     config
		list    sbom
		got     = map[string]bool{}
		byPlace = map[[2]string]*advisory{}
		dec     = json.NewDecoder(r)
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
			case "finding":
				var f finding
				if err = json.Unmarshal(body, &f); err == nil {
					err = add(byPlace, f)
				}
			default:
				// Progress lines and the advisories' texts.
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
	case cfg.Mode != kind.mode:
		return cfg, list, nil, fmt.Errorf("it is of a scan in mode %q", cfg.Mode)
	case cfg.Level != kind.level:
		return cfg, list, nil, fmt.Errorf("the scan is at the %q level, not at the %q level", cfg.Level, kind.level)
	case cfg.DBModified == "":
		return cfg, list, nil, errors.New("it does not say how old the advisory database was")
	case !got["SBOM"] || list.Go == "" || len(list.Modules) == 0:
		return cfg, list, nil, errors.New("it does not list the Go version and the modules that were scanned")
	}
	advisories := make([]advisory, 0, len(byPlace))
	for _, a := range byPlace {
		slices.Sort(a.functions)
		a.functions = slices.Compact(a.functions)
		advisories = append(advisories, *a)
	}
	slices.SortFunc(advisories, func(a, b advisory) int {
		return cmp.Or(cmp.Compare(b.level, a.level), cmp.Compare(a.id, b.id), cmp.Compare(a.module, b.module))
	})
	return cfg, list, advisories, nil
}

// add counts a finding under its advisory and module, at the closest level
// any of their findings reaches.
func add(byPlace map[[2]string]*advisory, f finding) error {
	if f.OSV == "" || len(f.Trace) == 0 || f.Trace[0].Module == "" {
		return errors.New("a finding names no advisory or no module")
	}
	place := f.Trace[0]
	a := byPlace[[2]string{f.OSV, place.Module}]
	if a == nil {
		a = &advisory{id: f.OSV, module: place.Module, version: place.Version, fixed: f.Fixed}
		byPlace[[2]string{f.OSV, place.Module}] = a
	}
	switch {
	case place.Function != "":
		a.level = called
		function := place.Function
		if place.Receiver != "" {
			function = place.Receiver + "." + function
		}
		a.functions = append(a.functions, place.Package+"."+function)
	case place.Package != "":
		a.level = max(a.level, imported)
	}
	return nil
}
