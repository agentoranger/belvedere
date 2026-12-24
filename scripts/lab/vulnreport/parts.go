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
	release                 string
	packages                []alpinePackage
}

type alpinePackage struct{ name, version, arch, source string }

var (
	releaseLine = regexp.MustCompile(`^Alpine (\d+\.\d+\S*)$`)
	packageLine = regexp.MustCompile(`^(\S+)-(\d[^-\s]*-r\d+) (\S+) \{(\S+)\}`)
	hashLine    = regexp.MustCompile(`^([0-9a-f]{64})  /usr/sbin/caddy$`)
)

// inventory reads a kiosk's list and the service's build information. The
// list also has the service's modules, indented as `go version -m` prints
// them, but those of the last end-to-end run: the build is of this tree.
func inventory(kiosk, build string) parts {
	var p parts
	for line := range strings.Lines(kiosk) {
		line = strings.TrimRight(line, "\r\n")
		if m := releaseLine.FindStringSubmatch(line); m != nil {
			p.release = m[1]
		} else if m := hashLine.FindStringSubmatch(line); m != nil {
			p.caddyHash = m[1]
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
	analysis struct {
		State  string `json:"state"`
		Detail string `json:"detail,omitempty"`
	}
	affected struct {
		Ref string `json:"ref"`
	}
	vulnerability struct {
		ID             string     `json:"id"`
		Source         source     `json:"source"`
		Description    string     `json:"description,omitempty"`
		Recommendation string     `json:"recommendation,omitempty"`
		Analysis       analysis   `json:"analysis"`
		Affects        []affected `json:"affects"`
		Properties     []property `json:"properties"`
	}
	document struct {
		Format          string          `json:"bomFormat"`
		Spec            string          `json:"specVersion"`
		Version         int             `json:"version"`
		Metadata        metadata        `json:"metadata"`
		Components      []component     `json:"components"`
		Vulnerabilities []vulnerability `json:"vulnerabilities"`
	}
)

// partsList writes the parts and their advisories as a CycloneDX document.
// Like the table it is published, so it says of a scan that did not run
// only that.
func partsList(p parts, results []result, all []row, version string, now time.Time) ([]byte, error) {
	service := component{Type: "application", Ref: partService, Name: "belvedere", Version: version,
		PURL: "pkg:github/agentoranger/belvedere@" + url.PathEscape(version)}
	d := document{Format: "CycloneDX", Spec: "1.6", Version: 1, Vulnerabilities: []vulnerability{},
		Metadata: metadata{Timestamp: now.UTC().Format(time.RFC3339), Component: service}}
	for _, r := range results {
		said := "NOT SCANNED"
		if r.err == nil {
			said = r.known + ": " + counted(len(r.found))
		}
		d.Metadata.Properties = append(d.Metadata.Properties, property{"belvedere:scan:" + r.of, said})
	}
	d.Components = modules(partService, p.service, p.serviceGo)
	if p.caddyVersion != "" {
		caddy := component{Type: "application", Ref: partCaddy, Name: "caddy", Version: strings.TrimPrefix(p.caddyVersion, "v"),
			Components: modules(partCaddy, p.caddy, p.caddyGo)}
		if p.caddyHash != "" {
			caddy.Hashes = []hash{{"SHA-256", p.caddyHash}}
		}
		d.Components = append(d.Components, caddy)
	}
	if p.release != "" {
		d.Components = append(d.Components, component{Type: "operating-system", Ref: partAlpine, Name: "alpine", Version: p.release})
	}
	for _, one := range p.packages {
		d.Components = append(d.Components, component{Type: "library", Ref: packageRef(one), Name: one.name, Version: one.version,
			PURL: fmt.Sprintf("pkg:apk/alpine/%s@%s?arch=%s&distro=alpine-%s&upstream=%s",
				url.PathEscape(one.name), url.PathEscape(one.version), one.arch, p.release, url.QueryEscape(one.source))})
	}
	for _, r := range all {
		v := vulnerability{ID: r.id, Source: source{"OSV", link(r.id)}, Description: r.summary,
			Analysis:   analysis{State: states[r.state()].analysis},
			Properties: []property{{"belvedere:found", levels[r.level]}}}
		if strings.HasPrefix(r.id, "GO-") {
			v.Source.Name = "Go Vulnerability Database"
		}
		if r.state() != underReview {
			v.Analysis.Detail = strings.TrimSpace(strings.TrimPrefix(r.assessment, states[r.state()].words))
		}
		var fixes []string
		for _, at := range r.places {
			v.Affects = append(v.Affects, refs(p, r.part, at)...)
			if at.fixed != "" {
				fixes = append(fixes, at.name+" "+at.fixed)
			}
		}
		if len(fixes) > 0 {
			v.Recommendation = "Fixed in " + strings.Join(fixes, ", ")
		}
		d.Vulnerabilities = append(d.Vulnerabilities, v)
	}
	body, err := json.MarshalIndent(d, "", "  ")
	return append(body, '\n'), err
}

// modules lists a Go program's modules and the standard library it has.
func modules(part string, all []place, goVersion string) []component {
	var list []component
	if goVersion != "" {
		all = append(slices.Clone(all), place{name: "stdlib", version: strings.TrimPrefix(goVersion, "go")})
	}
	for _, m := range all {
		// The package URL of a Go module is in lower case.
		purl := "pkg:golang/" + strings.ToLower(m.name) + "@" + url.PathEscape(m.version)
		if m.name == "stdlib" {
			purl = "pkg:golang/std@" + m.version
		}
		list = append(list, component{Type: "library", Ref: moduleRef(part, m.name), Name: m.name, Version: m.version, PURL: purl})
	}
	return list
}

func moduleRef(part, module string) string { return part + "/" + module }

func packageRef(p alpinePackage) string { return partAlpine + "/" + p.name }

// refs names the components that an advisory's place stands for: a module of
// the part, or every package built from the source that Alpine's advisory
// names.
func refs(p parts, part string, at place) []affected {
	if part != partAlpine {
		return []affected{{moduleRef(part, at.name)}}
	}
	var all []affected
	for _, one := range p.packages {
		if one.source == at.name && one.version == at.version {
			all = append(all, affected{packageRef(one)})
		}
	}
	return all
}
