package apply

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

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

// answerTime is how long the web server's program gets for one answer about
// itself. A program that hangs would otherwise hold the run, and its lock,
// for the run's whole time.
const answerTime = 20 * time.Second

// inventory keeps the web server's version and capabilities in the state.
// Only another program changes them, so the program is asked when its file
// changed, when refresh asks for it, and a minute after an attempt that left
// something open, until one leaves nothing open.
//
// Nothing that another program answered says what this one can do: with a
// new file the state starts empty, and until the program answers nothing
// beyond Caddy 2.11's capabilities is assumed. What the same program answered
// before stands when it is asked again and does not answer.
func (st *state) inventory(ctx context.Context, p Paths, tools toolset, refresh bool, now time.Time) {
	program, _ := filepath.EvalSymlinks(p.Caddy)
	file := stampOf(program)
	if file != "" {
		file = program + " " + file
	}
	same := file == st.CaddyFile
	if same && !refresh && (st.Capabilities.Problem == "" || now.Sub(st.Surveyed).Abs() < time.Minute) {
		return
	}
	st.Surveyed = now
	if !same {
		st.Caddy, st.CaddyFile, st.Capabilities = "", "", system.Capabilities{}
	}
	if file == "" {
		return
	}
	caps, err := survey(ctx, p, tools, program, now)
	if err != nil {
		st.Capabilities.Problem = "Failed to read the web server's capabilities: " + reason(err)
		return
	}
	if same {
		caps = after(caps, st.Capabilities)
	}
	st.Caddy, st.CaddyFile, st.Capabilities = caps.Caddy, file, caps
}

// survey asks the web server's program what it is and what it accepts.
func survey(ctx context.Context, p Paths, tools toolset, program string, now time.Time) (system.Capabilities, error) {
	caps := system.Capabilities{SHA256: digestOf(program)}
	out, err := answer(ctx, tools, p.Caddy+" version")
	if err != nil {
		return caps, fmt.Errorf("the program did not report its version: %s", cmp.Or(lastLine(out), err.Error()))
	}
	caps.Caddy, _, _ = strings.Cut(strings.TrimSpace(out), " ")
	// The update run keeps each of its builds in a folder of the build's name,
	// which starts with Caddy's version.
	if name := filepath.Base(filepath.Dir(program)); strings.HasPrefix(name, caps.Caddy+"-") {
		caps.Build = name
	}
	if out, err = answer(ctx, tools, p.Caddy+" build-info"); err != nil {
		return caps, fmt.Errorf("the program did not report its build: %s", cmp.Or(lastLine(out), err.Error()))
	}
	caps.Go, caps.Module = buildInfo(out)
	groups, suites := system.Values(system.Groups), system.Values(system.Suites)
	var open []string
	if caps.Groups, caps.Unsure, err = accepted(ctx, p, tools, groups, func(g string) string { return "curves " + g }); err != nil {
		return caps, err
	}
	if caps.Suites, open, err = accepted(ctx, p, tools, suites, func(s string) string { return "ciphers " + s }); err != nil {
		return caps, err
	}
	if caps.Unsure = append(caps.Unsure, open...); len(caps.Unsure) > 0 {
		caps.Problem = "The web server gave no definite answer about " + strings.Join(caps.Unsure, ", ") + ". It is asked again within two minutes."
	} else {
		caps.At = now.Round(0)
	}
	return caps, nil
}

// after returns what a survey found, read with what an earlier survey of the
// same program found: a name the program accepted then and gave no definite
// answer about now is still accepted, since the program is the same, and the
// time of the last complete answer stays. The problem stays too, so the
// program is asked again.
func after(now, earlier system.Capabilities) system.Capabilities {
	if now.Problem == "" {
		return now
	}
	now.At = earlier.At
	held := func(name string) bool {
		return slices.Contains(now.Unsure, name) && (slices.Contains(earlier.Groups, name) || slices.Contains(earlier.Suites, name))
	}
	keep := func(list []system.Option, accepted []string) []string {
		var all []string
		for _, name := range system.Values(list) {
			if slices.Contains(accepted, name) || held(name) {
				all = append(all, name)
			}
		}
		return all
	}
	now.Groups, now.Suites = keep(system.Groups, now.Groups), keep(system.Suites, now.Suites)
	now.Unsure = slices.DeleteFunc(slices.Clone(now.Unsure), func(name string) bool {
		return slices.Contains(now.Groups, name) || slices.Contains(now.Suites, name)
	})
	return now
}

// answer asks the web server's program, as its user, one question about
// itself.
func answer(ctx context.Context, tools toolset, line string) (string, error) {
	limited, cancel := context.WithTimeout(ctx, answerTime)
	defer cancel()
	return asCaddy(limited, tools, line)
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

// accepted sorts the names of a list by what Caddy's validation says of
// them: ok are those it accepts, and unsure those about which it gave no
// definite answer. A name counts as unsupported only when Caddy refuses it
// by name; a validation that timed out, could not read a file or did not
// start says nothing about the name.
//
// The list is validated whole first: with every name accepted, as for the
// suites, one start of Caddy answers for all of them. Before the names are
// tried one by one, a configuration without any of them is the control: if
// Caddy rejects that one too, the failure is not about a name, and it is an
// error, so that nothing is recorded for it.
func accepted(ctx context.Context, p Paths, tools toolset, names []string, line func(string) string) (ok, unsure []string, err error) {
	if _, err := probe(ctx, p, tools, line(strings.Join(names, " "))); err == nil {
		return names, nil, nil
	}
	if out, err := probe(ctx, p, tools, ""); err != nil {
		return nil, nil, fmt.Errorf("the web server's validation does not run: %s", cmp.Or(lastLine(out), err.Error()))
	}
	for _, name := range names {
		out, err := probe(ctx, p, tools, line(name))
		switch {
		case err == nil:
			ok = append(ok, name)
		case !refusedByName(out, name):
			unsure = append(unsure, name)
		}
	}
	if len(ok) == 0 {
		return nil, nil, fmt.Errorf("the web server accepted none of %s", strings.Join(names, ", "))
	}
	return ok, unsure, nil
}

// refusedByName reports whether Caddy's output refuses that name as one it
// does not know. Caddy 2.11 ends both of its messages, for a key exchange
// group and for a cipher suite, with "not supported: 'NAME'".
func refusedByName(out, name string) bool {
	return strings.Contains(out, "not supported: '"+name+"'")
}

// probe asks Caddy to validate a site with one line in its tls block, or
// with none. TLS 1.2 is on, so that its cipher suites are read too. The
// installed certificate stands in, so the probe reads what a real
// configuration reads.
func probe(ctx context.Context, p Paths, tools toolset, line string) (string, error) {
	config := filepath.Join(p.Web, probeFile)
	text := "{\n\tadmin off\n\tpersist_config off\n\tauto_https off\n}\n\nhttps:// {\n\ttls " +
		p.Certificate + " " + p.Key + " {\n\t\tprotocols tls1.2 tls1.3\n\t\t" + line + "\n\t}\n\trespond 204\n}\n"
	if err := put(config, []byte(text), 0o644, ""); err != nil {
		return "", err
	}
	defer os.Remove(config)
	limited, cancel := context.WithTimeout(ctx, answerTime)
	defer cancel()
	return validate(limited, p, tools, config, system.Web{})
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
