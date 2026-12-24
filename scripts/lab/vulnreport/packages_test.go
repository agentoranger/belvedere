package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// kiosk is a kiosk's list as the end-to-end run writes it, cut down. Two of
// its packages come from one source.
const kiosk = `listed 2027-01-12T10:00:00Z
Alpine 3.25.1
go version go1.27.5 linux/amd64
	dep	example.com/used	v0.0.4	h1:abc=
busybox-binsh-1.38.0-r13 x86_64 {busybox} (GPL-2.0-only) [installed]
libssl3-3.5.10-r0 x86_64 {openssl} (Apache-2.0) [installed]
openssh-server-10.6_p2-r0 x86_64 {openssh} (SSH-OpenSSH) [installed]
openssl-3.5.10-r0 x86_64 {openssl} (Apache-2.0) [installed]
`

// The first result is for the version known to have advisories.
func TestPackagesAreLookedUpByTheirSource(t *testing.T) {
	t.Parallel()
	var asked struct {
		Queries []struct {
			Package struct{ Name, Ecosystem string }
			Version string
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&asked); err != nil {
			t.Errorf("the request cannot be read: %v", err)
		}
		io.WriteString(w, `{"results":[{"vulns":[{"id":"ALPINE-CVE-0000-0009"}],"next_page_token":"more"},{},{"vulns":[{"id":"ALPINE-CVE-0000-0002"},{"id":"ALPINE-CVE-0000-0001"}]},{}]}`)
	}))
	defer server.Close()
	var out strings.Builder
	if err := lookup(strings.NewReader(kiosk), server.URL, &out); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, q := range asked.Queries {
		got = append(got, q.Package.Ecosystem+" "+q.Package.Name+" "+q.Version)
	}
	want := "Alpine:v3.25 openssl 1.0.0-r0, Alpine:v3.25 busybox 1.38.0-r13, Alpine:v3.25 openssl 3.5.10-r0, Alpine:v3.25 openssh 10.6_p2-r0"
	if strings.Join(got, ", ") != want {
		t.Errorf("asked for %q, want %q", got, want)
	}
	for _, want := range []string{
		"OSV on the packages: Alpine 3.25, 4 packages from 3 sources, asked at ",
		"advisories: 2 known\n  known    CVE-0000-0001  openssl 3.5.10-r0\n  known    CVE-0000-0002  openssl 3.5.10-r0\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the output lacks %q:\n%s", want, out.String())
		}
	}
}

// Nothing is known from each of these, so none may read as nothing found.
func TestLookupWithoutAWholeAnswerSaysSo(t *testing.T) {
	t.Parallel()
	const some = `{"vulns":[{"id":"ALPINE-CVE-0000-0009"}]}`
	for name, test := range map[string]struct {
		list, answer string
		status       int
		want         string
	}{
		"an Alpine release OSV does not know": {kiosk, `{"results":[{},{},{},{}]}`, 200, "no advisories for Alpine 3.25"},
		"too few results":                     {kiosk, `{"results":[` + some + `,{}]}`, 200, "answered for 2 of 4 packages"},
		"a package with more pages":           {kiosk, `{"results":[` + some + `,{},{"next_page_token":"more"},{}]}`, 200, "cut its answer for openssl short"},
		"an outage":                           {kiosk, "", 503, "503"},
		"no JSON":                             {kiosk, "<html>", 200, "cannot be read"},
		"a list without packages":             {"Alpine 3.25.1\n", "", 200, "no Alpine release or no package"},
		"a list without a release":            {strings.Replace(kiosk, "Alpine 3", "Other 3", 1), "", 200, "no Alpine release or no package"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(test.status)
				io.WriteString(w, test.answer)
			}))
			defer server.Close()
			var out strings.Builder
			err := lookup(strings.NewReader(test.list), server.URL, &out)
			if err == nil || !strings.Contains(err.Error(), test.want) || out.Len() != 0 {
				t.Errorf("error %v and output %q, want one that says %q and no output", err, out.String(), test.want)
			}
		})
	}
}
