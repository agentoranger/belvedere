package main

import (
	"encoding/json"
	"strings"
	"time"
)

// The parts of OpenVEX 0.2.0 that are used.
type (
	vexDocument struct {
		Context    string         `json:"@context"`
		ID         string         `json:"@id"`
		Author     string         `json:"author"`
		Role       string         `json:"role"`
		Timestamp  string         `json:"timestamp"`
		Version    int            `json:"version"`
		Tooling    string         `json:"tooling"`
		Statements []vexStatement `json:"statements"`
	}
	vexStatement struct {
		Vulnerability vexVulnerability `json:"vulnerability"`
		Products      []vexProduct     `json:"products"`
		Status        string           `json:"status"`
		Notes         string           `json:"status_notes"`
		Justification string           `json:"justification,omitempty"`
		Impact        string           `json:"impact_statement,omitempty"`
		Action        string           `json:"action_statement,omitempty"`
	}
	vexVulnerability struct {
		ID          string   `json:"@id"`
		Name        string   `json:"name"`
		Description string   `json:"description,omitempty"`
		Aliases     []string `json:"aliases,omitempty"`
	}
	vexProduct struct {
		vexComponent
		Subcomponents []vexComponent `json:"subcomponents,omitempty"`
	}
	vexComponent struct {
		ID          string            `json:"@id"`
		Identifiers map[string]string `json:"identifiers"`
	}
)

func vexPart(purl string) vexComponent {
	return vexComponent{purl, map[string]string{"purl": purl}}
}

// vex writes the assessment as an OpenVEX document, or nothing where there
// is no statement to make, which OpenVEX has no document for. It makes none
// about a component that was not scanned: which version a kiosk has is not
// known then.
func vex(a assessment) ([]byte, error) {
	d := vexDocument{
		Context: "https://openvex.dev/ns/v0.2.0",
		ID:      repository + "/releases/download/" + a.Product.Version + "/" + fileName(a.Product.Version, "openvex"),
		Author:  strings.TrimSuffix(repository, "/belvedere"), Role: "Maintainer",
		Timestamp: a.GeneratedAt.Format(time.RFC3339), Version: 1,
		Tooling: repository + "/tree/main/scripts/lab/vulnreport",
	}
	for _, v := range a.Vulnerabilities {
		if v.Detection == notScanned {
			continue
		}
		s := vexStatement{
			Vulnerability: vexVulnerability{ID: v.URL, Name: v.name(), Description: v.Title},
			Products:      []vexProduct{{vexComponent: vexPart(a.Product.PURL)}},
			Status:        v.Status,
			Notes:         "Component: " + v.Component + ". Detection level: " + v.Detection + ".",
			Justification: v.Justification,
		}
		for _, name := range append([]string{v.ID}, v.Aliases...) {
			if name != v.name() {
				s.Vulnerability.Aliases = append(s.Vulnerability.Aliases, name)
			}
		}
		for _, on := range v.Dependencies {
			s.Products[0].Subcomponents = append(s.Products[0].Subcomponents, vexPart(on.PURL))
		}
		switch v.Status {
		case affected:
			s.Action = v.Mitigation + " " + v.Resolution
		case notAffected:
			s.Impact = v.Statement
		case fixed:
			s.Notes += " " + v.Statement
		}
		d.Statements = append(d.Statements, s)
	}
	if d.Statements == nil {
		return nil, nil
	}
	body, err := json.MarshalIndent(d, "", "  ")
	return append(body, '\n'), err
}
