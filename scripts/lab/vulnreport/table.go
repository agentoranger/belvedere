package main

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// The table in SECURITY.md stands between two lines that a reader of the
// page does not see. Everything between them is written here, except each
// row's last column, the assessment: that is a person's, and is carried over
// for as long as the advisory is found.
const (
	begin = "<!-- Written by scripts/lab/advisories, which keeps the last column. -->\n"
	end   = "<!-- The end of what it writes. -->\n"
)

// The assessments, as a row's last column begins, and what CycloneDX calls
// each. The worst comes first, in this order in the table too.
var states = []struct{ words, analysis string }{
	{"Affected.", "exploitable"},
	{"Under review.", "in_triage"},
	{"Not affected.", "not_affected"},
}

const underReview = 1

// row is an advisory of one part with its assessment. line is the row as it
// was read, which is all that is left of an advisory whose part could not be
// scanned again.
type row struct {
	advisory
	assessment, line string
}

// state returns the row's place in states. What cannot be read as an
// assessment is none.
func (r row) state() int {
	for i, s := range states {
		if strings.HasPrefix(r.assessment, s.words) {
			return i
		}
	}
	return underReview
}

// split returns the document before, between and after the two lines.
func split(document string) (before, between, after string, err error) {
	before, rest, ok := strings.Cut(document, begin)
	between, after, ended := strings.Cut(rest, end)
	if !ok || !ended {
		return "", "", "", errors.New("it has no place for the table")
	}
	return before + begin, between, end + after, nil
}

// rowLine is a row as write makes it: the advisory's link, the part, how
// close it comes, and the assessment.
var rowLine = regexp.MustCompile(`^\| \[([^\]]+)\]\([^|]*\| (\w+): [^|]*\|[^|]*\| ([^|]*[^| ]) \|$`)

// rows reads the rows of the table.
func rows(table string) []row {
	var all []row
	for line := range strings.Lines(table) {
		line = strings.TrimSpace(line)
		if m := rowLine.FindStringSubmatch(line); m != nil {
			all = append(all, row{advisory{id: m[1], part: m[2]}, m[3], line})
		}
	}
	return all
}

// assessed joins what was found with the assessments of the rows before. A
// row whose advisory was not found again is dropped, unless one of the
// results says that a scan of its part did not run.
func assessed(found []advisory, old []row, results []result) []row {
	all := make([]row, 0, len(found))
	for _, a := range found {
		r := row{advisory: a, assessment: states[underReview].words}
		for _, o := range old {
			if o.id == a.id && o.part == a.part {
				r.assessment = o.assessment
			}
		}
		all = append(all, r)
	}
	for _, o := range old {
		again := slices.ContainsFunc(found, func(a advisory) bool { return a.id == o.id && a.part == o.part })
		if !again && slices.ContainsFunc(results, func(r result) bool { return r.part == o.part && r.err != nil }) {
			all = append(all, o)
		}
	}
	slices.SortStableFunc(all, func(a, b row) int {
		return cmp.Or(cmp.Compare(a.state(), b.state()), cmp.Compare(a.part, b.part), cmp.Compare(a.id, b.id))
	})
	return all
}

// write makes the table. It is published, and the reason of a scan that did
// not run can hold an address of the lab's network, so it gives none.
func write(results []result, all []row, now time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Scanned on %s:\n\n", now.UTC().Format("January 2, 2006"))
	for _, r := range results {
		name := strings.ToUpper(r.of[:1]) + r.of[1:]
		if r.err != nil {
			fmt.Fprintf(&b, "- **%s: NOT SCANNED.** The scan could not run, so nothing new is known, which is not the same as nothing found.\n", name)
			continue
		}
		fmt.Fprintf(&b, "- **%s:** %s. %s.\n", name, r.known, counted(len(r.found)))
	}
	if len(all) == 0 {
		return b.String()
	}
	b.WriteString("\n| Advisory | Where | How close | Assessment |\n| --- | --- | --- | --- |\n")
	for _, r := range all {
		if r.line != "" {
			b.WriteString(r.line + "\n")
			continue
		}
		about := ""
		for _, alias := range r.aliases {
			if strings.HasPrefix(alias, "CVE-") {
				about += " " + plain(alias)
			}
		}
		if r.summary != "" {
			about += "<br>" + plain(r.summary)
		}
		fmt.Fprintf(&b, "| [%s](%s)%s | %s: %s | %s | %s |\n",
			r.id, link(r.id), about, r.part, places(r.places), levels[r.level], r.assessment)
	}
	return b.String()
}

func counted(n int) string {
	switch n {
	case 0:
		return "No advisories"
	case 1:
		return "1 advisory"
	}
	return fmt.Sprintf("%d advisories", n)
}

// plain takes what Markdown or HTML would read as markup, and control
// characters, out of a text that someone else wrote.
func plain(text string) string {
	return strings.Join(strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsControl(r) || strings.ContainsRune(" |<>`[]*_\\", r)
	}), " ")
}

func places(all []place) string {
	var words []string
	for _, p := range all {
		name := p.name
		if name == "stdlib" {
			name = "Go's standard library"
		}
		if p.fixed == "" {
			words = append(words, fmt.Sprintf("%s %s", name, p.version))
		} else {
			words = append(words, fmt.Sprintf("%s %s (fixed in %s)", name, p.version, p.fixed))
		}
	}
	return strings.Join(words, ", ")
}

// link is an advisory's page: Go's own database, or OSV for Alpine's.
func link(id string) string {
	if strings.HasPrefix(id, "GO-") {
		return "https://pkg.go.dev/vuln/" + id
	}
	return "https://osv.dev/vulnerability/" + id
}
