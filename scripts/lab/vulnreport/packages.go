package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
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
var known = pkg{"openssl", "1.0.0-r0"}

// pkg is a source package at a version. Alpine's advisories name the source
// package, not the packages built from it.
type pkg struct{ name, version string }

// The lines of a kiosk's list (kiosk.txt) that say what is installed: the
// Alpine release, and a package as `apk list` writes it.
var (
	releaseLine = regexp.MustCompile(`^Alpine (\d+\.\d+)\S*$`)
	packageLine = regexp.MustCompile(`^\S+-(\d[^-\s]*-r\d+) \S+ \{(\S+)\}`)
)

// installed prints the advisories known to OSV for the Alpine packages in a
// kiosk's list, or returns why nothing is known.
func installed(file io.Reader, _ string, stdout io.Writer) error {
	return lookup(file, osv, stdout)
}

func lookup(file io.Reader, address string, stdout io.Writer) error {
	release, count := "", 0
	asked := []pkg{known}
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		if m := releaseLine.FindStringSubmatch(lines.Text()); m != nil {
			release = m[1]
		} else if m := packageLine.FindStringSubmatch(lines.Text()); m != nil {
			count++
			if p := (pkg{m[2], m[1]}); !slices.Contains(asked, p) {
				asked = append(asked, p)
			}
		}
	}
	if err := lines.Err(); err != nil {
		return err
	}
	if release == "" || count == 0 {
		return errors.New("the list names no Alpine release or no package")
	}
	found, err := ask(address, "Alpine:v"+release, asked)
	if err != nil {
		return err
	}
	if len(found[0]) == 0 {
		return fmt.Errorf("OSV has no advisories for Alpine %s", release)
	}
	var advisories []string
	for i, ids := range found[1:] {
		for _, id := range ids {
			p := asked[i+1]
			advisories = append(advisories, fmt.Sprintf("  known    %s  %s %s", strings.TrimPrefix(id, "ALPINE-"), p.name, p.version))
		}
	}
	slices.Sort(advisories)
	fmt.Fprintf(stdout, "OSV on the packages: Alpine %s, %d packages from %d sources, asked at %s\n",
		release, count, len(asked)-1, time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(stdout, "advisories: %d known\n", len(advisories))
	for _, line := range advisories {
		fmt.Fprintln(stdout, line)
	}
	return nil
}

// ask returns the advisories of each package, in the order asked. An answer
// that is not whole is an error: what it leaves out would read as nothing
// found.
func ask(address, ecosystem string, asked []pkg) ([][]string, error) {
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
	if err := json.NewDecoder(response.Body).Decode(&answer); err != nil {
		return nil, fmt.Errorf("OSV's answer cannot be read: %w", err)
	}
	if len(answer.Results) != len(asked) {
		return nil, fmt.Errorf("OSV answered for %d of %d packages", len(answer.Results), len(asked))
	}
	found := make([][]string, len(asked))
	for i, result := range answer.Results {
		// The version known to have advisories may have pages of them.
		if result.Next != "" && i > 0 {
			return nil, fmt.Errorf("OSV cut its answer for %s short", asked[i].name)
		}
		for _, v := range result.Vulns {
			found[i] = append(found[i], v.ID)
		}
	}
	return found, nil
}
