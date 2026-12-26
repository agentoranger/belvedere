package system

import (
	"cmp"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The two programs that the update run builds here, by their modules' paths.
const (
	Belvedere = "github.com/agentoranger/belvedere"
	Caddy     = "github.com/caddyserver/caddy/v2"
)

// The files that the update run leaves for the list of components. A line of
// the first two is a module of the service's build in use, or of Caddy's:
// its path, its version, its newest release, what the next build does with
// that, and its project's address with the module's folder there (see
// internal/caddy). A line of the third is an upgrade of one of Alpine's
// packages: `updated` or `available`, the package, and both versions.
const (
	ServiceFile  = "modules"
	CaddyFile    = "modules.caddy"
	PackagesFile = "packages"
)

// Retracted stands for the newest release of a module whose author withdrew
// the one in use and left none above it.
const Retracted = "retracted"

// What a build is made of besides modules, by names that stand for a path.
// Alpine's package of the compiler has the first one, too.
const (
	compiler     = "go"
	cryptography = "GOFIPS140"
)

// address matches a project's address that a page can lead to.
var address = regexp.MustCompile(`^https://[a-z0-9.-]+(/[\w.~+-]+)*$`)

// Part is a component of the installation.
type Part struct {
	// Path is a module's, by which advisories name it.
	Path, Version string
	// Before is the version that the last update replaced with this one.
	Before string
	// Newest is a newer release that the last update run or check found, or
	// Retracted. Held says that the program cannot be built with it yet.
	Newest string
	Held   bool
	// Project is the address of a module's project, and Folder where the
	// module is in it, as the module proxy says.
	Project, Folder string
}

// Build is a program that the update run built here: the program itself, what
// compiled it, the cryptographic module chosen for it, and its other modules
// by their paths. It is the zero value for one that was built elsewhere, as
// Alpine's Caddy is.
type Build struct {
	Name                      string // its folder's
	Program, Go, Cryptography Part
	Modules                   []Part
	Built                     time.Time
	// Checked is when newer releases were last looked for.
	Checked time.Time
}

// Components are what the installation is made of.
type Components struct {
	Alpine         Part
	Service, Caddy Build
}

// Components reads what the installation is made of: what the last update
// changed, and which newer releases were found and not installed.
func (d *Desk) Components() Components {
	parts := Components{Service: d.build("visitor", Belvedere, ServiceFile), Caddy: d.build("caddy", Caddy, CaddyFile)}
	release, _, _ := readIn(d.installed, "etc/alpine-release")
	parts.Alpine.Version = strings.TrimSpace(string(release))
	packages, _, _ := readIn(d.answers, PackagesFile)
	of := map[string][]*Part{"alpine-release": {&parts.Alpine}, compiler: {&parts.Service.Go, &parts.Caddy.Go}}
	for line := range strings.Lines(string(packages)) {
		words := append(strings.Fields(line), "", "", "", "")
		for _, part := range of[words[1]] {
			switch {
			case words[2] == words[3]:
				// Only Alpine's revision of the package is another one.
			case words[0] == "available" && words[2] == part.Version:
				part.Newest = words[3]
			case words[0] == "updated" && words[3] == part.Version:
				part.Before = words[2]
			}
		}
	}
	return parts
}

// build reads a program's build in use and compares it with the one that it
// replaced: of those in the folder that are older, the last of the same
// version, or else the last of all. A newer version that an operator went
// back from can lie there, too.
func (d *Desk) build(program, path, list string) Build {
	folder := filepath.Join(d.installed, "usr/local/lib", program)
	current, _ := os.Readlink(filepath.Join(folder, "current"))
	// An operator's link can have a whole path, or a slash at its end.
	current = filepath.Base(current)
	used, built := inputs(folder, current, path)
	if used == nil {
		return Build{}
	}
	var before map[string]string
	var at time.Time
	var alike int
	others, _ := os.ReadDir(folder)
	for _, other := range others {
		versions, when := inputs(folder, other.Name(), path)
		same := 0
		if versions[path] == used[path] {
			same = 1
		}
		if when.Before(built) && cmp.Or(same-alike, when.Compare(at)) > 0 {
			before, at, alike = versions, when, same
		}
	}
	found, checked := d.found(list)
	part := func(path string) Part {
		p := found[path]
		// What is newer was found for the version in the list. The project is
		// the same for all.
		if p.Version != used[path] || p.Newest == p.Version {
			p.Newest, p.Held = "", false
		}
		p.Path, p.Version = path, used[path]
		if before[path] != p.Version {
			p.Before = before[path]
		}
		return p
	}
	b := Build{Name: current, Program: part(path), Go: part(compiler), Cryptography: part(cryptography), Built: built, Checked: checked}
	for _, module := range slices.Sorted(maps.Keys(used)) {
		if module != path && module != compiler && module != cryptography {
			b.Modules = append(b.Modules, part(module))
		}
	}
	return b
}

// inputs reads the file with which the update run names all that a build is
// made of: the version of each thing by its path, and when it was built. The
// folder's name begins with the program's own version.
func inputs(folder, build, path string) (versions map[string]string, built time.Time) {
	text, built, err := readIn(folder, filepath.Join(build, "inputs"))
	if err != nil {
		return nil, built
	}
	version, _, _ := strings.Cut(build, "-")
	versions = map[string]string{path: version}
	for line := range strings.Lines(string(text)) {
		words := strings.Fields(line)
		if len(words) == 3 && strings.HasPrefix(words[2], "h1:") {
			versions[words[0]] = words[1]
			continue
		}
		for _, word := range words {
			if release, ok := strings.CutPrefix(word, compiler+"-"); ok {
				// Alpine's revision of the package is no part of Go's version.
				versions[compiler], _, _ = strings.Cut(release, "-")
			} else if module, ok := strings.CutPrefix(word, cryptography+"="); ok {
				versions[cryptography] = module
			}
		}
	}
	return versions, built
}

// found reads one of the update run's lists of modules, by their paths, and
// when it was made.
func (d *Desk) found(list string) (parts map[string]Part, checked time.Time) {
	text, checked, _ := readIn(d.answers, list)
	parts = map[string]Part{}
	for line := range strings.Lines(string(text)) {
		words := strings.Fields(line)
		if len(words) != 6 {
			continue
		}
		for i, word := range words {
			if word == "-" {
				words[i] = ""
			}
		}
		part := Part{Version: words[1], Newest: words[2], Held: words[3] == "held", Folder: words[5]}
		if address.MatchString(words[4]) {
			part.Project = words[4]
		}
		parts[words[0]] = part
	}
	return parts, checked
}
