package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
)

// The statuses, as OpenVEX names them.
const (
	affected    = "affected"
	underStudy  = "under_investigation"
	notAffected = "not_affected"
	fixed       = "fixed"
)

// statuses are in the order in which they are reported, each with its label
// and with CycloneDX's name for it.
var statuses = []struct{ name, label, analysis string }{
	{affected, "Affected", "exploitable"},
	{underStudy, "Under investigation", "in_triage"},
	{notAffected, "Not affected", "not_affected"},
	{fixed, "Fixed", "resolved"},
}

// justifications are OpenVEX's, each with the nearest of CycloneDX's, or
// none where that would say something else.
var justifications = map[string]string{
	"component_not_present":                             "code_not_present",
	"vulnerable_code_not_present":                       "code_not_present",
	"vulnerable_code_not_in_execute_path":               "code_not_reachable",
	"vulnerable_code_cannot_be_controlled_by_adversary": "",
	"inline_mitigations_already_exist":                  "protected_by_mitigating_control",
}

// record is the maintainer's judgment of one advisory in one component, as
// it stands in security/assessments.json. Everything published about the
// judgment comes from here.
type record struct {
	ID        string `json:"id"`
	Component string `json:"component"`
	Status    string `json:"status"`
	// Assessed is the day of the judgment.
	Assessed string `json:"assessed,omitempty"`

	// Why a component is not affected: OpenVEX's word, a sentence, and the
	// detection level at which that was judged. The judgment holds for no
	// closer one.
	Detection     string `json:"detection,omitempty"`
	Justification string `json:"justification,omitempty"`
	Statement     string `json:"statement,omitempty"`

	// What an administrator has to know of one that is.
	Title       string `json:"title,omitempty"`
	Impact      string `json:"impact,omitempty"`
	Summary     string `json:"summary,omitempty"`
	Description string `json:"description,omitempty"`
	Mitigation  string `json:"mitigation,omitempty"`
	Remediation string `json:"remediation,omitempty"`
	Resolution  string `json:"resolution,omitempty"`
}

// readRecords reads the dataset and refuses one that would publish a
// judgment without its reason, or an instruction that is not there.
func readRecords(body []byte) ([]record, error) {
	var all []record
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&all); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("something follows the list")
	}
	seen := map[[2]string]bool{}
	for _, r := range all {
		if err := r.check(); err != nil {
			return nil, fmt.Errorf("%s in %s: %w", r.ID, r.Component, err)
		}
		if key := [2]string{r.ID, r.Component}; seen[key] {
			return nil, fmt.Errorf("%s in %s: it is recorded twice", r.ID, r.Component)
		} else {
			seen[key] = true
		}
	}
	return all, nil
}

func (r record) check() error {
	if r.ID == "" || !slices.Contains(components, r.Component) {
		return errors.New("no advisory, or no component of a kiosk")
	}
	if _, err := time.Parse(time.DateOnly, r.Assessed); err != nil {
		return errors.New("no date of the assessment")
	}
	texts := []string{r.Title, r.Impact, r.Summary, r.Description, r.Mitigation, r.Remediation, r.Resolution}
	for _, text := range append(texts, r.Statement) {
		// They stand in Markdown tables.
		if strings.ContainsAny(text, "|\n") {
			return errors.New("a text has a line break or a vertical bar")
		}
	}
	_, justified := justifications[r.Justification]
	switch r.Status {
	case affected:
		if slices.Contains(texts, "") || r.Justification != "" {
			return errors.New("affected needs every text for the administrator, and no justification")
		}
	case notAffected:
		if !justified || r.Statement == "" {
			return errors.New("not_affected needs a justification of OpenVEX and a statement")
		}
		if !slices.Contains(levels[:], r.Detection) {
			return errors.New("not_affected needs the detection level that was judged")
		}
	case fixed:
		if r.Title == "" || r.Statement == "" {
			return errors.New("fixed needs a title and a statement")
		}
	default:
		return fmt.Errorf("the status %q is none that is recorded", r.Status)
	}
	return nil
}

// The assessment is what is published as JSON, and the source of the page
// and of both other files.
type (
	assessment struct {
		Schema          string          `json:"$schema"`
		SchemaVersion   string          `json:"schemaVersion"`
		Product         product         `json:"product"`
		ScannedAt       time.Time       `json:"scannedAt"`
		GeneratedAt     time.Time       `json:"generatedAt"`
		Complete        bool            `json:"complete"`
		Summary         []tally         `json:"summary"`
		Coverage        []scan          `json:"coverage"`
		Vulnerabilities []vulnerability `json:"vulnerabilities"`
	}
	product struct {
		Name       string `json:"name"`
		Version    string `json:"version"`
		PURL       string `json:"purl"`
		Repository string `json:"repository"`
	}
	// tally counts a component's advisories by status. Without a complete
	// scan the counts are only of what is known.
	tally struct {
		Component          string `json:"component"`
		Complete           bool   `json:"complete"`
		Advisories         int    `json:"advisories"`
		Affected           int    `json:"affected"`
		UnderInvestigation int    `json:"underInvestigation"`
		NotAffected        int    `json:"notAffected"`
		Fixed              int    `json:"fixed"`
	}
	vulnerability struct {
		record
		URL          string       `json:"url"`
		Aliases      []string     `json:"aliases"`
		Detection    string       `json:"detection"`
		Functions    []string     `json:"functions,omitempty"`
		Dependencies []dependency `json:"dependencies"`
		Severity     severity     `json:"severity"`
		Exposure     string       `json:"exposure,omitempty"`
	}
	dependency struct {
		Name         string `json:"name"`
		Version      string `json:"version"`
		FixedVersion string `json:"fixedVersion,omitempty"`
		PURL         string `json:"purl"`
		// ref is its name in the CycloneDX document.
		ref string
	}
)

// What stands in place of a detection level where the scan has no finding.
const (
	notDetected = "Not detected"
	notScanned  = "Not scanned"
)

func (a assessment) with(status string) []vulnerability {
	var all []vulnerability
	for _, v := range a.Vulnerabilities {
		if v.Status == status {
			all = append(all, v)
		}
	}
	return all
}

// cve returns the advisory's CVE identifier, or "" for none.
func (v vulnerability) cve() string {
	if i := slices.IndexFunc(v.Aliases, cveID.MatchString); i >= 0 {
		return v.Aliases[i]
	}
	return ""
}

// name is the identifier that administrators know an advisory by.
func (v vulnerability) name() string { return cmp.Or(v.cve(), v.ID) }

// assess joins the findings with the records.
//
// A finding without a record is under investigation. So is one whose record
// says that it was fixed, or that it does not affect a kiosk while the scan
// comes closer to the vulnerable code than when that was judged. A record
// without a finding is published only where that says something: its
// component could not be scanned, so the record is the last that is known;
// it was fixed; or it affects a kiosk, which stands until a person has seen
// why the scan no longer finds it.
//
// notes tells the maintainer which records to look at again, and why.
func assess(p parts, results []result, records []record, about map[string]detail, a assessment) (_ assessment, notes []string) {
	note := func(r record, format string, args ...any) {
		notes = append(notes, fmt.Sprintf("%s in %s ", r.ID, r.Component)+fmt.Sprintf(format, args...))
	}
	a.Complete = true
	incomplete := map[string]bool{}
	for _, r := range results {
		a.Coverage = append(a.Coverage, r.scan)
		if r.err != nil {
			a.Complete, incomplete[r.scan.Component] = false, true
		}
	}
	found := merged(results)
	a.Vulnerabilities = []vulnerability{}
	for _, f := range found {
		v := vulnerability{record: record{ID: f.id, Component: f.part, Status: underStudy}, Detection: levels[f.level], Functions: f.functions, Dependencies: []dependency{}}
		for _, r := range records {
			if r.ID != f.id || r.Component != f.part || r.Status == fixed {
				continue
			}
			if r.Status == notAffected && f.level > slices.Index(levels[:], r.Detection) {
				note(r, "was not affected as %q, and is now %q: assess it again", r.Detection, levels[f.level])
				continue
			}
			v.record = r
		}
		for _, at := range f.places {
			v.Dependencies = append(v.Dependencies, p.dependencies(f.part, at)...)
		}
		a.Vulnerabilities = append(a.Vulnerabilities, v)
	}
	for _, r := range records {
		if slices.ContainsFunc(found, func(f advisory) bool { return f.id == r.ID && f.part == r.Component }) {
			continue
		}
		v := vulnerability{record: r, Detection: notDetected, Dependencies: []dependency{}}
		if incomplete[r.Component] {
			v.Detection = notScanned
		} else if r.Status != fixed {
			note(r, "is no longer found: remove its record, or record it as fixed")
			if r.Status != affected {
				continue
			}
		}
		a.Vulnerabilities = append(a.Vulnerabilities, v)
	}
	for i := range a.Vulnerabilities {
		v := &a.Vulnerabilities[i]
		d := about[v.ID]
		v.URL, v.Aliases, v.Severity, v.Title = link(v.ID), d.aliases, d.severity, cmp.Or(v.Title, d.summary, v.ID)
		v.Exposure = v.Severity.exposure()
		// What the judgment was made from may have changed since its day.
		if day, err := time.Parse(time.DateOnly, v.Assessed); err == nil && v.Status != fixed && d.modified.After(day.AddDate(0, 0, 1)) {
			note(v.record, "was changed by its publisher on %s, after the assessment of %s: read it again", d.modified.Format(time.DateOnly), v.Assessed)
		}
	}
	slices.SortFunc(a.Vulnerabilities, func(v, w vulnerability) int {
		return cmp.Or(cmp.Compare(rank(v.Status), rank(w.Status)), cmp.Compare(w.Severity.Score, v.Severity.Score),
			cmp.Compare(v.Component, w.Component), cmp.Compare(v.ID, w.ID))
	})
	for _, name := range components {
		a.Summary = append(a.Summary, count(name, !incomplete[name], a.Vulnerabilities))
	}
	return a, notes
}

// rank returns a status's place in statuses.
func rank(status string) int {
	for i, s := range statuses {
		if s.name == status {
			return i
		}
	}
	return len(statuses)
}

// count counts the advisories of a component, or of all for "".
func count(component string, complete bool, all []vulnerability) tally {
	t := tally{Component: component, Complete: complete}
	for _, v := range all {
		if component != "" && v.Component != component {
			continue
		}
		t.Advisories++
		switch v.Status {
		case affected:
			t.Affected++
		case underStudy:
			t.UnderInvestigation++
		case notAffected:
			t.NotAffected++
		case fixed:
			t.Fixed++
		}
	}
	return t
}
