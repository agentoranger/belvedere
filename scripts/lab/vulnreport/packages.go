package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// osv is where OSV, the database that collects Alpine's advisories among
// others, answers for a list of packages in one request.
const osv = "https://api.osv.dev/v1/querybatch"

// OSV answers for an Alpine release it does not know as it does for a
// package without an advisory. So the request also asks about a version
// known to have advisories, and an answer without any for it says nothing
// about the others.
var known = place{name: "openssl", version: "1.0.0-r0"}

// lookup finds the advisories known to OSV for a kiosk's Alpine packages.
// They name the source package, not the packages built from it.
func lookup(p parts, address string) result {
	r := result{part: partAlpine, of: "Alpine's packages"}
	asked := []place{known}
	for _, one := range p.packages {
		asked = union(asked, []place{{name: one.source, version: one.version}})
	}
	if p.release == "" || len(p.packages) == 0 {
		r.err = errors.New("the kiosk's list names no Alpine release or no package")
		return r
	}
	// OSV knows the release line, 3.25, not its point releases.
	line := strings.Join(strings.SplitN(p.release, ".", 3)[:2], ".")
	found, err := ask(address, "Alpine:v"+line, asked)
	if err == nil && len(found[0]) == 0 {
		err = fmt.Errorf("OSV has no advisories for Alpine %s", line)
	}
	if err != nil {
		r.err = err
		return r
	}
	for i, ids := range found[1:] {
		for _, id := range ids {
			r.found = append(r.found, advisory{id: id, part: partAlpine, level: installed, places: []place{asked[i+1]}})
		}
	}
	r.known = fmt.Sprintf("OSV, Alpine %s, %d packages from %d sources", p.release, len(p.packages), len(asked)-1)
	return r
}

// ask returns the advisories of each package, in the order asked. An answer
// that is not whole is an error: what it leaves out would read as nothing
// found.
func ask(address, ecosystem string, asked []place) ([][]string, error) {
	type name struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	}
	type query struct {
		Package name   `json:"package"`
		Version string `json:"version"`
	}
	queries := make([]query, len(asked))
	for i, p := range asked {
		queries[i] = query{name{p.name, ecosystem}, p.version}
	}
	body, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, err
	}
	client := http.Client{Timeout: 30 * time.Second}
	response, err := client.Post(address, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OSV answered %s", response.Status)
	}
	var answer struct {
		Results []struct {
			Vulns []struct {
				ID string `json:"id"`
			} `json:"vulns"`
			Next string `json:"next_page_token"`
		} `json:"results"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 16<<20)).Decode(&answer); err != nil {
		return nil, fmt.Errorf("OSV's answer cannot be read: %w", err)
	}
	if len(answer.Results) != len(asked) {
		return nil, fmt.Errorf("OSV answered for %d of %d packages", len(answer.Results), len(asked))
	}
	found := make([][]string, len(asked))
	for i, one := range answer.Results {
		// The version known to have advisories may have pages of them.
		if one.Next != "" && i > 0 {
			return nil, fmt.Errorf("OSV cut its answer for %s short", asked[i].name)
		}
		for _, v := range one.Vulns {
			found[i] = append(found[i], v.ID)
		}
		slices.Sort(found[i])
	}
	return found, nil
}
