package apply

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

// taken validates an offered certificate and deletes its file from the
// service's folder, whether or not it is accepted, so a key does not stay
// there after the run that answers its request. offer is the file's text,
// or unfit the reason it could not be read. It returns the certificate to
// install, or why there is none, worded for the page.
func taken(data *os.Root, offer []byte, unfit error, now time.Time) (*certs.Bundle, string) {
	_ = data.Remove(filepath.Join(system.Folder, system.Offered))
	if unfit == nil {
		var bundle *certs.Bundle
		if bundle, unfit = certs.Handed(offer, now); unfit == nil {
			return bundle, ""
		}
	}
	return nil, "Failed to apply the certificate: " + reason(unfit)
}

// lastLine returns the last line of a program's output, which is where
// Caddy reports what it rejects, without the indent that a package manager
// gives it.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	line := strings.TrimSpace(lines[len(lines)-1])
	if len(line) > 400 {
		line = line[:400]
	}
	return line
}

// served copies the web server's certificate, without its key, to the
// folder where the service reads it.
func served(p Paths) {
	certificate, err := os.ReadFile(p.Certificate)
	if err != nil {
		return
	}
	_ = keep(filepath.Join(p.Answers, system.ServedFile), certificate, 0o644)
}

// published copies the configuration that the web server runs to the folder
// where the service reads it, for the Web Server page. The text is this
// program's own, made from choices out of fixed lists, and names no secret.
// One that is missing or over the size a page reads takes the copy away.
func published(p Paths) {
	copied := filepath.Join(p.Answers, system.ConfigFile)
	if config, err := os.ReadFile(started(p)); err != nil || len(config) > system.MaxFile {
		_ = os.Remove(copied)
	} else {
		_ = keep(copied, config, 0o644)
	}
}

// healthy tries fifteen times, two seconds apart: half a minute if the web
// server refuses connections, longer if attempts hit their five-second
// timeout. The request never leaves the container, so the certificate,
// validated before it was installed, is not verified here. The client offers
// HTTP/2 and HTTP/1.1, of which the web server has at least one.
func healthy(ctx context.Context, host string) error {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2: true,
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: bare(host)},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:443")
			},
		},
	}
	defer client.CloseIdleConnections()
	err := errors.New("no answer")
	for range 15 {
		var request *http.Request
		if request, err = http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/healthz", nil); err != nil {
			return err
		}
		var response *http.Response
		if response, err = client.Do(request); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("the service answered %d", response.StatusCode)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return err
}

// options returns what the options file of Caddy's service must hold for the
// choices: which configuration it runs, and its FIPS mode. The lines of anyone
// else in the file stay, before these: of two that set one variable, the
// shell takes the last.
func options(p Paths, choices system.Web) string {
	ours := []string{
		"# Written by " + brand.Name + " (visitor system). Caddy runs the configuration",
		"# that is made from the choices on the Web server page.",
		"caddy_opts=\"--config " + filepath.Join(p.Web, configFile) + " --adapter caddyfile\"",
	}
	have, _ := os.ReadFile(p.Options)
	var lines []string
	for line := range strings.Lines(string(have)) {
		line = strings.TrimSuffix(line, "\n")
		if _, mode := fipsLine(line); !mode && !slices.Contains(ours, line) {
			lines = append(lines, line)
		}
	}
	return strings.Join(append(append(lines, ours...), fipsVariable+fipsMode(choices)), "\n") + "\n"
}

// fipsVariable starts the line of the options file that states the FIPS mode.
const fipsVariable = "caddy_fips="

// fipsLine returns the mode that a line states, as the shell reads it: a
// comment can follow.
func fipsLine(line string) (mode string, found bool) {
	mode, found = strings.CutPrefix(strings.TrimSpace(line), fipsVariable)
	mode, _, _ = strings.Cut(strings.ReplaceAll(mode, "\t", " "), " ")
	return strings.Trim(mode, `"'`), found
}

// fipsMode returns the choices' FIPS mode as Caddy's service and Go name it.
func fipsMode(choices system.Web) string {
	if choices.FIPS == system.FIPSRequired {
		return "on"
	}
	return "off"
}

// fipsOption returns the FIPS mode that the options file states, or "".
func fipsOption(p Paths) string {
	stated := ""
	have, _ := os.ReadFile(p.Options)
	for line := range strings.Lines(string(have)) {
		if mode, found := fipsLine(line); found {
			stated = mode
		}
	}
	return stated
}

// keep writes a file as put does, unless it already has that content.
func keep(path string, body []byte, mode fs.FileMode) error {
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, body) {
		return nil
	}
	return put(path, body, mode, "")
}

// put writes a file atomically: the data is synced to disk, and the mode
// and, if group is not empty, owner root and that group are set, before the
// file is renamed into place.
func put(path string, body []byte, mode fs.FileMode, group string) (err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	fresh := path + ".new"
	_ = os.Remove(fresh)
	file, err := os.OpenFile(fresh, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	// A failed put leaves no copy behind, which of a key would stay
	// until the next put of the same path.
	defer func() {
		if err != nil {
			_ = os.Remove(fresh)
		}
	}()
	_, err = file.Write(body)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := os.Chmod(fresh, mode); err != nil {
		return err
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return err
		}
		gid, err := strconv.Atoi(g.Gid)
		if err != nil {
			return err
		}
		if err := os.Chown(fresh, 0, gid); err != nil {
			return err
		}
	}
	return os.Rename(fresh, path)
}
