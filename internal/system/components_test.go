package system

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// What the two programs are made of is read in their builds, what the last
// update changed from the build that each replaced, and what is newer from
// the lists of the last update run or check.
func TestComponentsAreReadFromTheBuilds(t *testing.T) {
	t.Parallel()
	const (
		before = "go-1.27.4-r1 x86_64\nCGO_ENABLED=0 GOAMD64=v4 GOFIPS140=v1.26.0-aaaaaaaa go build -trimpath .\ncaddy.initd 5e5e\n"
		after  = "go-1.27.5-r0 x86_64\nCGO_ENABLED=0 GOAMD64=v4 GOFIPS140=v1.26.0-cd900eea go build -trimpath .\ncaddy.initd 5e5e\n"

		changed, same, added = "example.com/changed", "example.com/same", "example.com/added"
	)
	// The first build is of this time, each other an hour later than the one
	// before it, and the lists a day.
	first := time.Date(2026, 12, 26, 2, 11, 0, 0, time.UTC)
	checked := first.AddDate(0, 0, 1)
	for _, c := range []struct {
		when    string
		current string      // the program, and where its link leads
		builds  [][2]string // each build's folder and its file `inputs`
		answers map[string]string
		want    Components
	}{
		{when: "no program was built here"},
		{when: "a rebuild of the same release", current: "caddy/v2.11.9-b",
			builds: [][2]string{
				{"caddy/v2.9.1-z", before + Caddy + " v2.9.1 h1:a=\n" + changed + " v0.9.0 h1:b=\n"},
				{"caddy/v2.11.9-c", before + Caddy + " v2.11.9 h1:a=\n" + changed + " v1.0.0 h1:b=\n" + same + " v1.0.0 h1:c=\n"},
				{"caddy/v2.11.9-b", after + Caddy + " v2.11.9 h1:a=\n" + changed + " v1.1.0 h1:d=\n" + same + " v1.0.0 h1:c=\n" + added + " v1.0.0 h1:e=\n"},
			},
			answers: map[string]string{
				CaddyFile: Caddy + " v2.11.9 v2.12.0 program https://github.com/caddyserver/caddy -\n" +
					changed + " v1.1.0 - - - -\n" +
					same + " v1.0.0 v1.2.0 held https://example.com/a/project.git sub/folder\n" +
					added + " v1.0.0 retracted - http://example.com/project -\n" + "a damaged line\n",
				PackagesFile: "available go 1.27.5 1.27.6\n",
			},
			want: Components{Caddy: Build{Name: "v2.11.9-b", Built: first.Add(2 * time.Hour), Checked: checked,
				Program:      Part{Path: Caddy, Version: "v2.11.9", Newest: "v2.12.0", Project: "https://github.com/caddyserver/caddy"},
				Go:           Part{Path: "go", Version: "1.27.5", Before: "1.27.4", Newest: "1.27.6"},
				Cryptography: Part{Path: "GOFIPS140", Version: "v1.26.0-cd900eea", Before: "v1.26.0-aaaaaaaa"},
				Modules: []Part{{Path: added, Version: "v1.0.0", Newest: Retracted}, {Path: changed, Version: "v1.1.0", Before: "v1.0.0"},
					{Path: same, Version: "v1.0.0", Newest: "v1.2.0", Held: true, Project: "https://example.com/a/project.git", Folder: "sub/folder"}},
			}}},
		{when: "a newer release", current: "caddy//usr/local/lib/caddy/v2.11.11-c",
			builds: [][2]string{{"caddy/v2.11.9-a", changed + " v1.0.0 h1:a=\n"}, {"caddy/v2.11.10-b", changed + " v1.1.0 h1:b=\n"}, {"caddy/v2.11.11-c", changed + " v1.2.0 h1:c=\n"}},
			want: Components{Caddy: Build{Name: "v2.11.11-c", Built: first.Add(2 * time.Hour),
				Program: Part{Path: Caddy, Version: "v2.11.11", Before: "v2.11.10"}, Go: Part{Path: "go"}, Cryptography: Part{Path: "GOFIPS140"},
				Modules: []Part{{Path: changed, Version: "v1.2.0", Before: "v1.1.0"}},
			}}},
		{when: "a rebuild after an operator went back from a newer release", current: "caddy/v2.11.9-d",
			builds: [][2]string{{"caddy/v2.11.9-z", changed + " v0.9.0 h1:a=\n"}, {"caddy/v2.11.9-b", changed + " v1.0.0 h1:b=\n"},
				{"caddy/v2.12.0-c", changed + " v1.5.0 h1:c=\n"}, {"caddy/v2.11.9-d", changed + " v1.1.0 h1:d=\n"}},
			want: Components{Caddy: Build{Name: "v2.11.9-d", Built: first.Add(3 * time.Hour),
				Program: Part{Path: Caddy, Version: "v2.11.9"}, Go: Part{Path: "go"}, Cryptography: Part{Path: "GOFIPS140"},
				Modules: []Part{{Path: changed, Version: "v1.1.0", Before: "v1.0.0"}},
			}}},
		{when: "back on the older build by hand, with the list of the newer one", current: "visitor/v1.2.2-aaaa-go",
			builds: [][2]string{{"visitor/v1.2.2-aaaa-go", before + changed + " v1.0.0 h1:b=\n"}, {"visitor/v1.2.3-bbbb-go", after + changed + " v1.1.0 h1:d=\n"}},
			answers: map[string]string{
				ServiceFile:  Belvedere + " v1.2.3 v1.2.4 program - -\n" + changed + " v1.1.0 v1.3.0 - https://example.com/project -\n",
				PackagesFile: "available go 1.27.5 1.27.6\nupdated go 1.27.4 1.27.5\nupdated alpine-release 3.25.0 3.25.1\n",
			},
			want: Components{Alpine: Part{Version: "3.25.1", Before: "3.25.0"}, Service: Build{Name: "v1.2.2-aaaa-go", Built: first, Checked: checked,
				Program:      Part{Path: Belvedere, Version: "v1.2.2"},
				Go:           Part{Path: "go", Version: "1.27.4"},
				Cryptography: Part{Path: "GOFIPS140", Version: "v1.26.0-aaaaaaaa"},
				Modules:      []Part{{Path: changed, Version: "v1.0.0", Project: "https://example.com/project"}},
			}}},
		{when: "the newest release, and other revisions of the packages", current: "visitor/v1.2.3-bbbb-go/",
			builds: [][2]string{{"visitor/v1.2.3-bbbb-go", "go-1.27.5-r0 x86_64\n" + same + " v1.0.0 h1:c=\n"}},
			answers: map[string]string{ServiceFile: Belvedere + " v1.2.3 v1.2.3 program - -\n",
				PackagesFile: "updated go 1.27.5 1.27.5\nupdated alpine-release 3.25.1 3.25.1\navailable go 1.27.5 1.27.5\navailable alpine-release 3.25.1 3.26.0\n"},
			want: Components{Alpine: Part{Version: "3.25.1", Newest: "3.26.0"}, Service: Build{Name: "v1.2.3-bbbb-go", Built: first, Checked: checked,
				Program: Part{Path: Belvedere, Version: "v1.2.3"}, Go: Part{Path: "go", Version: "1.27.5"}, Cryptography: Part{Path: "GOFIPS140"},
				Modules: []Part{{Path: same, Version: "v1.0.0"}},
			}}},
	} {
		installed, answers := t.TempDir(), t.TempDir()
		put := func(name, text string, at time.Time) {
			t.Helper()
			if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o755), os.WriteFile(name, []byte(text), 0o644), os.Chtimes(name, at, at)); err != nil {
				t.Fatal(err)
			}
		}
		programs := filepath.Join(installed, "usr/local/lib")
		for i, build := range c.builds {
			put(filepath.Join(programs, build[0], "inputs"), build[1], first.Add(time.Duration(i)*time.Hour))
		}
		if program, build, ok := strings.Cut(c.current, "/"); ok {
			// Alpine's own program lies beside the builds, without the file.
			if err := errors.Join(os.Symlink(build, filepath.Join(programs, program, "current")), os.Mkdir(filepath.Join(programs, program, "alpine"), 0o755)); err != nil {
				t.Fatal(err)
			}
		}
		for name, text := range c.answers {
			put(filepath.Join(answers, name), text, checked)
		}
		if c.want.Alpine.Version != "" {
			put(filepath.Join(installed, "etc/alpine-release"), c.want.Alpine.Version+"\n", first)
		}
		root, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = root.Close() })
		desk, err := Open(root, answers, installed)
		if err != nil {
			t.Fatal(err)
		}
		got := desk.Components()
		for _, at := range []*time.Time{&got.Service.Built, &got.Service.Checked, &got.Caddy.Built, &got.Caddy.Checked} {
			*at = at.UTC()
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: the components are\n%+v\nwant\n%+v", c.when, got, c.want)
		}
	}
}
