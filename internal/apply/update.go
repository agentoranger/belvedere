package apply

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
)

// The update run builds the web server and starts it, and holds the root
// job's lock meanwhile. It is a shell script, so it asks this program what
// has its rules here: which cryptographic module to build with, whether a
// build would serve what is in force, and whether the web server does.

// question answers one of the update run's questions, or a person's request
// for a setup code. It returns the text to print or, as an error, why the
// answer is no.
func question(ctx context.Context, p Paths, tools toolset, words []string, now time.Time) (string, error) {
	switch words[0] {
	case "setup":
		return setUp(p, now)
	case "module":
		return moduleIn(words[1], system.Validated)
	}
	problem := ""
	if len(words) > 1 {
		problem = judge(ctx, p, tools, words[1], now)
	} else {
		problem = proven(ctx, p.installed(), tools, now)
	}
	if problem != "" {
		return "", errors.New(problem)
	}
	return "", nil
}

// moduleIn returns the version of the first of the validated modules that the
// installation of Go in root carries. An archive of that name that is not the
// validated one ends the search: no other module stands in for it.
func moduleIn(root string, validated []system.Module) (string, error) {
	for _, module := range validated {
		archive := filepath.Join(root, "lib", "fips140", module.Version+".zip")
		if _, err := os.Stat(archive); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if digestOf(archive) != module.Archive {
			return "", fmt.Errorf("the installed Go's archive of the FIPS module %s is not the validated one", module.Version)
		}
		return module.Version, nil
	}
	return "", errors.New("the installed Go has no validated FIPS module")
}

// judge returns why a program that is not installed yet would not serve what
// is in force, or "". It must have a validated module whether or not FIPS
// mode is on, so that the mode can be turned on without another build.
func judge(ctx context.Context, p Paths, tools toolset, program string, now time.Time) string {
	p.Caddy = program
	st, _ := remembered(p)
	st.CaddyFile = ""
	st.inventory(ctx, p, tools, true, now)
	if !st.Capabilities.Known() {
		return "The web server's program does not answer."
	}
	// A build is installed only on what it answered: the update run's next
	// start asks it again.
	if open := st.Capabilities.Unsure; len(open) > 0 {
		return "The web server's program gave no definite answer about " + strings.Join(open, ", ") + "."
	}
	if why := st.Capabilities.FIPSReady(); why != "" {
		return why
	}
	choices, config := st.inForce(p), filepath.Join(p.Web, configFile)
	if _, err := os.Stat(config); err != nil {
		config = p.Shipped
	}
	if _, err := choices.Resolve(st.Capabilities, first(chainOf(p))); err != nil {
		return reason(err)
	}
	if out, err := validate(ctx, p, tools, config, choices); err != nil {
		return "The active configuration was rejected: " + lastLine(out)
	}
	return ""
}

// proven returns why the web server does not serve what is in force, or "".
// Whether a certificate from Let's Encrypt is still trusted is not asked: no
// build can change it, and one that expired must not keep the kiosk from the
// next. Nothing is saved: the root job's next run sees the new program itself.
func proven(ctx context.Context, p Paths, tools toolset, now time.Time) string {
	st, _ := remembered(p)
	st.inventory(ctx, p, tools, false, now)
	st.Verified, st.ACME.Certificate = nil, ""
	st.check(ctx, p, tools, false, now)
	return st.Verified.Problem
}
