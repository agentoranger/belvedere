package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Where the public records are read. Only the identifiers of advisories and
// the names and versions of public packages are sent.
type addresses struct{ osv, cve string }

var public = addresses{osv: "https://api.osv.dev/v1/", cve: "https://cveawg.mitre.org/api/cve/"}

var (
	cveID     = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)
	cveWithin = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)
)

// errNoRecord is the answer of a database that has no such record.
var errNoRecord = errors.New("no such record")

// detail is what the public databases say about an advisory.
type detail struct {
	summary  string
	aliases  []string
	severity severity
	modified time.Time
}

// severity is a published rating, never one of ours. A kiosk's own exposure
// is the assessment's subject, not the rating's.
type severity struct {
	// Status is rated, not_rated where no CVE record has a score, or
	// unavailable where the record could not be read.
	Status      string  `json:"status"`
	Rating      string  `json:"rating,omitempty"`
	Score       float64 `json:"score,omitempty"`
	CVSSVersion string  `json:"cvssVersion,omitempty"`
	Vector      string  `json:"vector,omitempty"`
	// Issuer is who gave the score, by its name in the CVE program.
	Issuer string `json:"issuer,omitempty"`
	Source string `json:"source,omitempty"`
}

// exposure is where an attack comes from, as the vector states it.
func (s severity) exposure() string {
	for metric, words := range map[string]string{
		"/AV:N": "Network", "/AV:A": "Adjacent network", "/AV:L": "Local", "/AV:P": "Physical",
	} {
		if strings.Contains(s.Vector, metric+"/") {
			return words
		}
	}
	return ""
}

func (s severity) String() string {
	switch s.Status {
	case "rated":
		issuer := s.Issuer
		switch issuer {
		case "CISA-ADP":
			issuer = "CISA"
		case "GitHub_M":
			issuer = "GitHub"
		}
		return fmt.Sprintf("%.1f %s (CVSS %s, %s)", s.Score, s.Rating, s.CVSSVersion, plain(issuer))
	case "not_rated":
		return "Not rated"
	}
	return "Unavailable"
}

// details looks up every advisory at once. What cannot be read is told by
// the severity, and in trouble for whoever runs the command.
func details(at addresses, all []advisory) (about map[string]detail, trouble []error) {
	var (
		group sync.WaitGroup
		lock  sync.Mutex
	)
	about = map[string]detail{}
	asked := map[string]bool{}
	for _, a := range all {
		if asked[a.id] {
			continue
		}
		asked[a.id] = true
		group.Go(func() {
			d, err := look(at, a)
			lock.Lock()
			defer lock.Unlock()
			about[a.id] = d
			if err != nil {
				trouble = append(trouble, fmt.Errorf("%s: %w", a.id, err))
			}
		})
	}
	group.Wait()
	return about, trouble
}

// look reads one advisory's record in OSV, which knows an alias sooner than
// the scanner's database, and then the CVE record.
func look(at addresses, a advisory) (detail, error) {
	d := detail{summary: a.summary, aliases: []string{}, severity: severity{Status: "unavailable"}}
	var record struct {
		Summary  string    `json:"summary"`
		Aliases  []string  `json:"aliases"`
		Upstream []string  `json:"upstream"`
		Modified time.Time `json:"modified"`
	}
	err := get(at.osv+"vulns/"+url.PathEscape(a.id), &record)
	d.modified = record.Modified
	// Alpine's advisories carry the CVE in their own identifier.
	names := slices.Concat(a.aliases, record.Aliases, record.Upstream, cveWithin.FindAllString(a.id, -1))
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		if name != a.id {
			d.aliases = append(d.aliases, name)
		}
	}
	if d.summary == "" {
		d.summary = record.Summary
	}
	i := slices.IndexFunc(d.aliases, cveID.MatchString)
	if i < 0 {
		if err == nil {
			d.severity.Status = "not_rated"
		}
		return d, err
	}
	rated, err := rate(at.cve + d.aliases[i])
	if errors.Is(err, errNoRecord) {
		rated, err = severity{Status: "not_rated"}, nil
	}
	if err == nil {
		d.severity = rated
		if rated.Status == "rated" {
			d.severity.Source = cveLink(d.aliases[i])
		}
	}
	return d, err
}

// rate takes the score out of a CVE record: that of the authority that
// published the CVE, or else of one that added to it, by the newest version
// of CVSS it used.
func rate(address string) (severity, error) {
	type container struct {
		Provider struct {
			Name string `json:"shortName"`
		} `json:"providerMetadata"`
		Metrics []map[string]json.RawMessage `json:"metrics"`
	}
	var record struct {
		Containers struct {
			CNA container   `json:"cna"`
			ADP []container `json:"adp"`
		} `json:"containers"`
	}
	if err := get(address, &record); err != nil {
		return severity{Status: "unavailable"}, err
	}
	for _, one := range append([]container{record.Containers.CNA}, record.Containers.ADP...) {
		for _, version := range []string{"4.0", "3.1", "3.0"} {
			for _, metric := range one.Metrics {
				body, ok := metric["cvssV"+strings.ReplaceAll(version, ".", "_")]
				if !ok {
					continue
				}
				var score struct {
					Base     float64 `json:"baseScore"`
					Severity string  `json:"baseSeverity"`
					Vector   string  `json:"vectorString"`
				}
				if err := json.Unmarshal(body, &score); err != nil || len(score.Severity) < 2 {
					return severity{Status: "unavailable"}, errors.New("its CVE record has a score that cannot be read")
				}
				return severity{Status: "rated", Rating: score.Severity[:1] + strings.ToLower(score.Severity[1:]),
					Score: score.Base, CVSSVersion: version, Vector: score.Vector, Issuer: one.Provider.Name}, nil
			}
		}
	}
	return severity{Status: "not_rated"}, nil
}

// get reads one JSON document.
func get(address string, into any) error {
	client := http.Client{Timeout: 30 * time.Second}
	response, err := client.Get(address)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return errNoRecord
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", response.Request.URL.Host, response.Status)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(into)
}

func cveLink(id string) string { return "https://www.cve.org/CVERecord?id=" + id }
