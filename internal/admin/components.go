package admin

import (
	"cmp"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/agentoranger/belvedere/internal/system"
)

// group is a part of the Updates page's list of components: the programs and
// what they run on, or under a title the modules of a program, with the build
// that has them, the SHA-256 of its file, when it was built, and when newer
// versions were last looked for. Held says that one of these is held back.
type group struct {
	Title, Build, SHA256, Built, Checked string
	Held                                 bool
	Rows                                 []row
}

// row is a component in the list. Path is a module's, by which an advisory
// names it; Address leads to its project, and Project is that address as the
// page shows it. Between the pieces of a name, a line may break.
type row struct {
	Path, Address, Version string
	Name, Project          []string
	Marks                  []mark
}

// mark is something to notice about a version. Class gives it a color, which
// says no more than the words.
type mark struct{ Words, Class string }

// checksum is the SHA-256 of the running program's file. The file is large,
// so it is read once, for the first page that shows it.
var checksum = sync.OnceValue(func() string {
	// The link leads to the running file, also once an update replaced it.
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		return ""
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sum.Sum(nil))
})

// installed returns what the kiosk runs, as the update run left it. caddy is
// what the root job last reported.
func (h *Handler) installed(caddy system.Capabilities) system.Components {
	parts := h.system.Components()
	if parts.Caddy.Built.IsZero() {
		// Alpine's, which only the root job knows.
		parts.Caddy.Program = system.Part{Path: system.Caddy, Version: caddy.Caddy}
		parts.Caddy.Go = system.Part{Version: strings.TrimPrefix(caddy.Go, "go")}
	}
	if parts.Service.Built.IsZero() {
		// The update run of a release before v0.31.0 did not write down what it
		// built this one from. The next run does.
		version, _, _ := strings.Cut(h.version, "-")
		parts.Service.Program = system.Part{Path: system.Belvedere, Version: version}
		parts.Service.Go = system.Part{Version: strings.TrimPrefix(runtime.Version(), "go")}
	}
	return parts
}

// components lists what the kiosk runs, to be held against the repository's
// SECURITY.md. What is not known is left out.
func (h *Handler) components(r *http.Request, parts system.Components, caddy system.Capabilities) []group {
	if caddy.Build != parts.Caddy.Name {
		// For some seconds after an update, the root job's report is of the web
		// server before.
		caddy.SHA256 = ""
	}
	const golang = "https://github.com/golang/go"
	first := group{}
	first.add("Belvedere", "", parts.Service.Program)
	first.add("Caddy", "", parts.Caddy.Program)
	first.add("Alpine Linux", "https://alpinelinux.org", parts.Alpine)
	first.add("Go", golang, parts.Service.Go)
	if parts.Caddy.Name == "" && parts.Caddy.Go.Version != parts.Service.Go.Version {
		first.add("Go of Caddy", golang, parts.Caddy.Go)
	}
	groups := []group{first}
	for _, program := range []struct {
		title, sum string
		system.Build
	}{{"Modules of Belvedere", checksum(), parts.Service}, {"Modules of Caddy", caddy.SHA256, parts.Caddy}} {
		if len(program.Modules) == 0 {
			continue
		}
		g := group{Title: program.title, Build: program.Name, SHA256: program.sum, Built: h.when(r, program.Built), Checked: h.when(r, program.Checked)}
		for _, module := range program.Modules {
			g.add("", "", module)
		}
		if program.Go.Version != parts.Service.Go.Version {
			// One of the two was not built again since Go's last release.
			g.add("Go", golang, program.Go)
		}
		g.add("Go Cryptographic Module", golang, program.Cryptography)
		// What there is to notice comes first.
		slices.SortStableFunc(g.Rows, func(a, b row) int {
			return cmp.Or(min(len(b.Marks), 1)-min(len(a.Marks), 1), slices.CompareFunc(a.Name, b.Name, func(a, b string) int {
				return strings.Compare(strings.ToLower(a), strings.ToLower(b))
			}))
		})
		groups = append(groups, g)
	}
	return groups
}

// add adds a component whose version is known, with the name and the address
// of its project if these are not to be told from its module's path.
func (g *group) add(name, address string, part system.Part) {
	if part.Version == "" {
		return
	}
	line := row{Version: release(part.Version)}
	if address == "" {
		var module string
		module, address = project(part)
		name, line.Path = cmp.Or(name, module), part.Path
	}
	line.Address, line.Name, line.Project = address, strings.SplitAfter(name, "/"), strings.SplitAfter(short.Replace(address), "/")
	switch {
	case part.Newest == "":
	case part.Newest == system.Retracted:
		line.Marks = append(line.Marks, mark{"withdrawn by its author", "due"})
	case part.Held:
		g.Held = true
		line.Marks = append(line.Marks, mark{release(part.Newest) + " held back", ""})
	default:
		line.Marks = append(line.Marks, mark{release(part.Newest) + " available", "due"})
	}
	if part.Before != "" {
		line.Marks = append(line.Marks, mark{"updated from " + release(part.Before), "pass"})
	}
	g.Rows = append(g.Rows, line)
}

// release writes a module's version as those of the other components are.
func release(version string) string {
	return strings.TrimSuffix(strings.TrimPrefix(version, "v"), "+incompatible")
}

// major matches what a module's path, or its folder, has at its end for its
// major version.
var major = regexp.MustCompile(`(^|[/.])v[0-9]+$`)

// short writes the address of a project as the page shows it.
var short = strings.NewReplacer("https://github.com/", "github/", "https://gitlab.com/", "gitlab/", "https://", "")

// homes are the projects of modules for which neither the module proxy nor
// the path says where to read them.
var homes = map[string]string{
	"google.golang.org/protobuf":         "https://github.com/protocolbuffers/protobuf-go",
	"gopkg.in/yaml.v3":                   "https://github.com/go-yaml/yaml",
	"rsc.io/qr":                          "https://github.com/rsc/qr",
	"software.sslmate.com/src/go-pkcs12": "https://github.com/SSLMate/go-pkcs12",
}

// project returns a module's name and the address of its project: what the
// module proxy says, or else what the path does, which for a name of its own
// leads to Go's list of packages. A project with several modules has each in
// a folder, which is then part of the name. The proxy knows Go's own modules
// by a server for which GitHub has a copy to read.
func project(part system.Part) (name, address string) {
	address, folder := cmp.Or(homes[part.Path], strings.TrimSuffix(part.Project, ".git")), part.Folder
	words := append(strings.SplitN(part.Path, "/", 4), "", "", "")
	switch {
	case words[0] == "golang.org":
		address, folder = "https://github.com/golang/"+words[2], words[3]
	case address != "":
	case words[0] == "github.com":
		address, folder = "https://github.com/"+words[1]+"/"+words[2], words[3]
	default:
		_, name, _ = strings.Cut(major.ReplaceAllString(part.Path, ""), "/")
		return name, "https://pkg.go.dev/" + part.Path
	}
	return path.Join(path.Base(address), major.ReplaceAllString(folder, "")), address
}
