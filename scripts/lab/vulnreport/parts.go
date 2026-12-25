package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// parts is what a release consists of on one kiosk: the service's modules,
// Caddy with its modules, and Alpine's packages.
type parts struct {
	service, caddy          []place
	serviceGo, caddyGo      string
	caddyVersion, caddyHash string
	// caddyBuilt reports that the kiosk built its Caddy: it is not Alpine's.
	// caddyCrypto is the version of the cryptographic module in it, which is
	// not the one of its Go.
	caddyBuilt  bool
	caddyCrypto string
	release     string
	packages    []alpinePackage
	// listed is when the kiosk made its list.
	listed time.Time
}

// cryptoModule is the name that Go's module cache has for the validated
// cryptographic module. No advisory names it: they name Go.
const cryptoModule = "golang.org/fips140"

type alpinePackage struct{ name, version, arch, source string }

var (
	releaseLine = regexp.MustCompile(`^Alpine (\d+\.\d+\S*)$`)
	packageLine = regexp.MustCompile(`^(\S+)-(\d[^-\s]*-r\d+) (\S+) \{(\S+)\}`)
	hashLine    = regexp.MustCompile(`^([0-9a-f]{64})  (/usr/local/bin|/usr/sbin)/caddy$`)
)

// inventory reads a kiosk's list and the service's build information. The
// list also has the service's modules, indented as `go version -m` prints
// them, but those of the last end-to-end run: the build is of this tree.
func inventory(kiosk, build string) parts {
	var p parts
	for line := range strings.Lines(kiosk) {
		line = strings.TrimRight(line, "\r\n")
		if at, ok := strings.CutPrefix(line, "listed "); ok {
			p.listed, _ = time.Parse(time.RFC3339, at)
		} else if m := releaseLine.FindStringSubmatch(line); m != nil {
			p.release = m[1]
		} else if m := hashLine.FindStringSubmatch(line); m != nil {
			p.caddyHash, p.caddyBuilt = m[1], m[2] == "/usr/local/bin"
		} else if version, ok := strings.CutPrefix(line, "build\tGOFIPS140="); ok {
			p.caddyCrypto = version
		} else if m := packageLine.FindStringSubmatch(line); m != nil {
			p.packages = append(p.packages, alpinePackage{m[1], m[2], m[3], m[4]})
		} else if !strings.HasPrefix(line, "\t") {
			buildLine(line, &p.caddy, &p.caddyGo)
		}
	}
	for _, m := range p.caddy {
		if m.name == "github.com/caddyserver/caddy/v2" {
			p.caddyVersion = m.version
		}
	}
	for line := range strings.Lines(build) {
		if version, ok := strings.CutPrefix(strings.TrimSpace(line), "visitor: "); ok {
			p.serviceGo = version
		} else if strings.HasPrefix(line, "\t") {
			buildLine(line[1:], &p.service, &p.serviceGo)
		}
	}
	return p
}

// buildLine reads one line of a Go program's build information.
func buildLine(line string, modules *[]place, goVersion *string) {
	fields := strings.Fields(line)
	switch {
	case len(fields) == 2 && fields[0] == "go":
		*goVersion = fields[1]
	case len(fields) >= 3 && fields[0] == "dep":
		*modules = append(*modules, place{name: fields[1], version: fields[2]})
	case len(fields) >= 3 && fields[0] == "=>" && len(*modules) > 0:
		// Built from another module in place of the one before.
		(*modules)[len(*modules)-1] = place{name: fields[1], version: fields[2]}
	}
}

// The parts of CycloneDX 1.6 that the list uses.
type (
	component struct {
		Type       string      `json:"type"`
		Ref        string      `json:"bom-ref"`
		Name       string      `json:"name"`
		Version    string      `json:"version,omitempty"`
		Hashes     []hash      `json:"hashes,omitempty"`
		PURL       string      `json:"purl,omitempty"`
		Components []component `json:"components,omitempty"`
	}
	hash struct {
		Algorithm string `json:"alg"`
		Content   string `json:"content"`
	}
	property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	metadata struct {
		Timestamp  string     `json:"timestamp"`
		Component  component  `json:"component"`
		Properties []property `json:"properties"`
	}
	source struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	reference struct {
		ID     string `json:"id"`
		Source source `json:"source"`
	}
	rating struct {
		Source   source  `json:"source"`
		Score    float64 `json:"score"`
		Severity string  `json:"severity"`
		Method   string  `json:"method"`
		Vector   string  `json:"vector"`
	}
	analysis struct {
		State         string `json:"state"`
		Justification string `json:"justification,omitempty"`
		Detail        string `json:"detail,omitempty"`
	}
	target struct {
		Ref string `json:"ref"`
	}
	listed struct {
		ID             string      `json:"id"`
		Source         source      `json:"source"`
		References     []reference `json:"references,omitempty"`
		Ratings        []rating    `json:"ratings,omitempty"`
		Description    string      `json:"description,omitempty"`
		Recommendation string      `json:"recommendation,omitempty"`
		Workaround     string      `json:"workaround,omitempty"`
		Analysis       analysis    `json:"analysis"`
		Affects        []target    `json:"affects"`
		Properties     []property  `json:"properties"`
	}
	document struct {
		Format          string      `json:"bomFormat"`
		Spec            string      `json:"specVersion"`
		Version         int         `json:"version"`
		Metadata        metadata    `json:"metadata"`
		Components      []component `json:"components"`
		Vulnerabilities []listed    `json:"vulnerabilities"`
	}
)

// partsList writes the parts and the assessment as a CycloneDX document.
func partsList(p parts, a assessment) ([]byte, error) {
	service := component{Type: "application", Ref: partService, Name: "belvedere", Version: a.Product.Version, PURL: a.Product.PURL}
	d := document{Format: "CycloneDX", Spec: "1.6", Version: 1, Vulnerabilities: []listed{},
		Metadata: metadata{Timestamp: a.GeneratedAt.Format(time.RFC3339), Component: service}}
	for _, s := range a.Coverage {
		d.Metadata.Properties = append(d.Metadata.Properties, property{"belvedere:scan:" + s.Target, s.said()})
	}
	d.Components = modules(partService, p.service, p.serviceGo)
	if p.caddyVersion != "" {
		all := p.caddy
		if p.caddyCrypto != "" {
			all = append(slices.Clone(all), place{name: cryptoModule, version: p.caddyCrypto})
		}
		caddy := component{Type: "application", Ref: partCaddy, Name: "caddy", Version: strings.TrimPrefix(p.caddyVersion, "v"),
			Components: modules(partCaddy, all, p.caddyGo)}
		if p.caddyHash != "" {
			caddy.Hashes = []hash{{"SHA-256", p.caddyHash}}
		}
		d.Components = append(d.Components, caddy)
	}
	if p.release != "" {
		d.Components = append(d.Components, component{Type: "operating-system", Ref: alpineRef, Name: "alpine", Version: p.release})
	}
	for _, one := range p.packages {
		d.Components = append(d.Components, component{Type: "library", Ref: packageRef(one), Name: one.name, Version: one.version, PURL: packageURL(p, one)})
	}
	for _, v := range a.Vulnerabilities {
		// Without a scan nobody knows which version the advisory names.
		if v.Detection != notScanned {
			d.Vulnerabilities = append(d.Vulnerabilities, v.listed())
		}
	}
	body, err := json.MarshalIndent(d, "", "  ")
	return append(body, '\n'), err
}

// listed is the advisory in CycloneDX's terms.
func (v vulnerability) listed() listed {
	l := listed{ID: v.ID, Source: source{"OSV", v.URL}, Description: v.Title, Workaround: v.Mitigation,
		Analysis:   analysis{statuses[rank(v.Status)].analysis, justifications[v.Justification], strings.TrimSpace(v.Statement + " " + v.Description)},
		Properties: []property{{"belvedere:found", v.Detection}}}
	if strings.HasPrefix(v.ID, "GO-") {
		l.Source.Name = "Go Vulnerability Database"
	}
	for _, alias := range v.Aliases {
		of := source{"OSV", link(alias)}
		if cveID.MatchString(alias) {
			of = source{"CVE Program", cveLink(alias)}
		} else if strings.HasPrefix(alias, "GHSA-") {
			of = source{"GitHub Advisory Database", "https://github.com/advisories/" + alias}
		}
		l.References = append(l.References, reference{alias, of})
	}
	if s := v.Severity; s.Status == "rated" {
		method := map[string]string{"4.0": "CVSSv4", "3.1": "CVSSv31", "3.0": "CVSSv3"}[s.CVSSVersion]
		l.Ratings = []rating{{source{s.Issuer, s.Source}, s.Score, strings.ToLower(s.Rating), method, s.Vector}}
	}
	var fixes []string
	for _, on := range v.Dependencies {
		l.Affects = append(l.Affects, target{on.ref})
		if on.FixedVersion != "" {
			fixes = append(fixes, on.Name+" "+on.FixedVersion)
		}
	}
	if l.Affects == nil {
		l.Affects = []target{{strings.Replace(v.Component, partAlpine, alpineRef, 1)}}
	}
	if len(fixes) > 0 {
		l.Recommendation = "Fixed in " + strings.Join(fixes, ", ")
	}
	return l
}

// modules lists a Go program's modules and the standard library it has.
func modules(part string, all []place, goVersion string) []component {
	var list []component
	if goVersion != "" {
		all = append(slices.Clone(all), place{name: "stdlib", version: strings.TrimPrefix(goVersion, "go")})
	}
	for _, m := range all {
		list = append(list, component{Type: "library", Ref: moduleRef(part, m.name), Name: m.name, Version: m.version, PURL: moduleURL(m)})
	}
	return list
}

// alpineRef is Alpine's name in the document's references.
const alpineRef = "Alpine"

func moduleRef(part, module string) string { return part + "/" + module }

func packageRef(p alpinePackage) string { return alpineRef + "/" + p.name }

// moduleURL is a Go module's package URL, which is in lower case.
func moduleURL(m place) string {
	if m.name == "stdlib" {
		return "pkg:golang/std@" + m.version
	}
	return "pkg:golang/" + strings.ToLower(m.name) + "@" + url.PathEscape(m.version)
}

func packageURL(p parts, one alpinePackage) string {
	return fmt.Sprintf("pkg:apk/alpine/%s@%s?arch=%s&distro=alpine-%s&upstream=%s",
		url.PathEscape(one.name), url.PathEscape(one.version), one.arch, p.release, url.QueryEscape(one.source))
}

// built are the packages that a kiosk has from an Alpine source, which is
// what Alpine's advisories name.
func (p parts) built(source, version string) []alpinePackage {
	var all []alpinePackage
	for _, one := range p.packages {
		if one.source == source && one.version == version {
			all = append(all, one)
		}
	}
	return all
}

// dependencies are what a kiosk has of the place that an advisory names: a
// module, or every package built from an Alpine source.
func (p parts) dependencies(part string, at place) []dependency {
	if part != partAlpine {
		name, version := at.name, strings.TrimPrefix(at.version, "v")
		if name == "stdlib" {
			name = "Go standard library"
		} else {
			// The scanner's report has the version without the letter.
			at.version = "v" + version
		}
		return []dependency{{name, version, at.fixed, moduleURL(at), moduleRef(part, at.name)}}
	}
	var all []dependency
	for _, one := range p.built(at.name, at.version) {
		all = append(all, dependency{one.name, one.version, at.fixed, packageURL(p, one), packageRef(one)})
	}
	return all
}
