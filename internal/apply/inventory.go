package apply

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentoranger/belvedere/internal/system"
)

// probeFile is the configuration that the inventory asks Caddy to validate,
// in root's folder, where Caddy's user can read it.
const probeFile = "probe.Caddyfile"

// asCaddy runs a command line as the web server's user: root never runs the
// web server's program itself.
func asCaddy(ctx context.Context, tools toolset, line string) (string, error) {
	return tools.Run(ctx, "su", "-s", "/bin/sh", "caddy", "-c", line)
}

// validate has the web server's program check a configuration as its service
// runs it: as its user and in the FIPS mode of the choices.
func validate(ctx context.Context, p Paths, tools toolset, config string, choices system.Web) (string, error) {
	return asCaddy(ctx, tools, "GODEBUG=fips140="+fipsMode(choices)+" "+p.Caddy+" validate --config "+config+" --adapter caddyfile")
}

// inventory keeps the web server's version and capabilities in the state.
// Only another program changes them, so the program is asked only when its
// file changed. An answer that did not come is asked for again in the next
// run; until then nothing beyond Caddy 2.11's capabilities is assumed. A
// state from a release that recorded the file without capabilities is asked
// too, or FIPS mode would wait for the next Caddy release.
func (st *state) inventory(ctx context.Context, p Paths, tools toolset) {
	program, _ := filepath.EvalSymlinks(p.Caddy)
	file := stampOf(program)
	if file != "" {
		file = program + " " + file
	}
	if file == st.CaddyFile && (file == "" || st.Capabilities.Known()) {
		return
	}
	st.Caddy, st.CaddyFile, st.Capabilities = "", "", system.Capabilities{}
	if file == "" {
		return
	}
	out, err := asCaddy(ctx, tools, p.Caddy+" version")
	if err != nil {
		return
	}
	caps := system.Capabilities{SHA256: digestOf(program)}
	caps.Caddy, _, _ = strings.Cut(strings.TrimSpace(out), " ")
	// The update run keeps each of its builds in a folder of the build's name,
	// which starts with Caddy's version.
	if name := filepath.Base(filepath.Dir(program)); strings.HasPrefix(name, caps.Caddy+"-") {
		caps.Build = name
	}
	if out, err = asCaddy(ctx, tools, p.Caddy+" build-info"); err != nil {
		return
	}
	caps.Go, caps.Module = buildInfo(out)
	// Each list is validated whole first: with every name accepted, as for
	// the suites, one start of Caddy answers for all of them.
	groups, suites := system.Values(system.Groups), system.Values(system.Suites)
	if caps.Groups, err = accepted(ctx, p, tools, groups, func(g string) string { return "curves " + g }); err != nil {
		return
	}
	if caps.Suites, err = accepted(ctx, p, tools, suites, func(s string) string { return "ciphers " + s }); err != nil {
		return
	}
	st.Caddy, st.CaddyFile, st.Capabilities = caps.Caddy, file, caps
}

// digestOf returns the SHA-256 digest of a file, or "" if it cannot be read.
func digestOf(path string) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, file); err != nil {
		return ""
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// accepted returns the names of a list that Caddy's validation accepts. A
// failure that is not about the names, such as Caddy failing to start at
// all, is an error, so that nothing is recorded as unsupported for it.
func accepted(ctx context.Context, p Paths, tools toolset, names []string, line func(string) string) ([]string, error) {
	if probe(ctx, p, tools, line(strings.Join(names, " "))) == nil {
		return names, nil
	}
	var ok []string
	for _, name := range names {
		if probe(ctx, p, tools, line(name)) == nil {
			ok = append(ok, name)
		}
	}
	if len(ok) == 0 {
		return nil, fmt.Errorf("the web server accepted none of %s", strings.Join(names, ", "))
	}
	return ok, nil
}

// probe asks Caddy to validate a site with one line in its tls block. TLS
// 1.2 is on, so that its cipher suites are read too. The installed
// certificate stands in, so the probe reads what a real configuration reads.
func probe(ctx context.Context, p Paths, tools toolset, line string) error {
	config := filepath.Join(p.Web, probeFile)
	text := "{\n\tadmin off\n\tpersist_config off\n\tauto_https off\n}\n\nhttps:// {\n\ttls " +
		p.Certificate + " " + p.Key + " {\n\t\tprotocols tls1.2 tls1.3\n\t\t" + line + "\n\t}\n\trespond 204\n}\n"
	if err := put(config, []byte(text), 0o644, ""); err != nil {
		return err
	}
	defer os.Remove(config)
	_, err := validate(ctx, p, tools, config, system.Web{})
	return err
}

// buildInfo reads the Go version and the FIPS module from `caddy
// build-info`, whose lines are tab-separated: "go go1.27.5" and, for a
// program built with a frozen module, "build GOFIPS140=v1.26.0-cd900eea". A
// program built without one uses Go's development module, reported as empty.
func buildInfo(out string) (goVersion, module string) {
	for line := range strings.Lines(out) {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 2 && fields[0] == "go":
			goVersion = fields[1]
		case len(fields) == 2 && fields[0] == "build" && strings.HasPrefix(fields[1], "GOFIPS140="):
			module = strings.TrimPrefix(fields[1], "GOFIPS140=")
			if module == "off" || module == "latest" {
				module = ""
			}
		}
	}
	return goVersion, module
}
