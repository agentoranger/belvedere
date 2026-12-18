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
		if bundle, _, unfit = certs.Handed(offer, now); unfit == nil {
			return bundle, ""
		}
	}
	return nil, "Failed to apply the certificate: " + reason(unfit)
}

// web applies the choices to the web server and installs the certificate, if
// there is one. On failure it restores the previous state and returns the
// reason, worded for the page.
func web(ctx context.Context, p Paths, tools toolset, choices system.Web, bundle *certs.Bundle) string {
	config := filepath.Join(p.Web, configFile)
	wanted := choices.Caddyfile()
	live, _ := os.ReadFile(config)
	have, _ := os.ReadFile(p.Options)
	if string(live) == wanted && string(have) == options(p) && bundle == nil {
		return ""
	}
	// An installation with the default choices already runs this text, as
	// the file shipped with its release, so there is no reason to restart.
	if live == nil && bundle == nil && wanted == system.Defaults().Web.Caddyfile() {
		return ""
	}

	before := []saved{save(config, ""), save(p.Options, ""), save(filepath.Join(p.Web, hostFile), "")}
	if bundle != nil {
		before = append(before, save(p.Certificate, p.Group), save(p.Key, p.Group))
	}
	problem, down := change(ctx, p, tools, choices, bundle)
	if problem == "" && down == nil {
		return ""
	}
	for _, file := range before {
		file.restore()
	}
	if down == nil {
		return problem
	}
	// Caddy runs with the files that were just taken back. The restart with
	// the restored files gets its own timeout, because the failure may have
	// been this run's timeout expiring.
	problem = "Failed to apply the change: the web server did not respond. The previous settings were restored"
	again, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollback)
	defer cancel()
	if _, err := tools.Run(again, "rc-service", "caddy", "restart"); err != nil {
		problem += ", but the web server still did not start. Check it from the container's console"
	}
	return problem + ". (" + down.Error() + ")"
}

// change puts the new files in place and proves that the web server runs
// with them. It stops at the first step that fails and returns the reason,
// worded for the page. If that step is the restart or the health check,
// Caddy runs with the new files, and change returns the cause as down in
// place of a problem: the caller words it once it knows whether Caddy
// starts again with the previous files.
func change(ctx context.Context, p Paths, tools toolset, choices system.Web, bundle *certs.Bundle) (problem string, down error) {
	config := filepath.Join(p.Web, configFile)
	err := errors.Join(put(config, []byte(choices.Caddyfile()), 0o644, ""), put(p.Options, []byte(options(p)), 0o644, ""))
	if bundle != nil && err == nil {
		var certificate, key []byte
		if certificate, key, err = bundle.PEM(); err == nil {
			err = errors.Join(put(p.Certificate, certificate, 0o640, p.Group), put(p.Key, key, 0o640, p.Group))
		}
	}
	if err != nil {
		return "Failed to write the files of the web server: " + reason(err), nil
	}
	// Caddy validates the configuration as the user it runs as, which also
	// proves that it can read the key.
	if out, err := tools.Run(ctx, "su", "-s", "/bin/sh", "caddy", "-c", "caddy validate --config "+config+" --adapter caddyfile"); err != nil {
		return "Failed to apply the change: the web server rejected it and was left unchanged. Web server output: " + lastLine(out), nil
	}
	// The host name for the health check, used here and by the update run,
	// which reads it from the file.
	host, named := "localhost", ""
	if choices.Restrict {
		host, named = choices.Names[0], choices.Names[0]
	}
	if err := put(filepath.Join(p.Web, hostFile), []byte(named+"\n"), 0o644, ""); err != nil {
		return "Failed to write the files of the web server: " + reason(err), nil
	}
	if _, err := tools.Run(ctx, "rc-service", "caddy", "restart"); err != nil {
		return "", err
	}
	return "", tools.Healthy(ctx, host)
}

// lastLine returns the last line of a program's output, which is where
// Caddy reports what it rejects.
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	line := lines[len(lines)-1]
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

// healthy tries fifteen times, two seconds apart: half a minute if the web
// server refuses connections immediately, longer if attempts hit their
// five-second timeout. The request never leaves the container, so the
// certificate is not verified here; it was validated before it was
// installed.
func healthy(ctx context.Context, host string) error {
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host},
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

// options returns the file content that tells Caddy's service to run the
// configuration generated here.
func options(p Paths) string {
	return "# Written by " + brand.Name + " (visitor system). Caddy runs the configuration\n" +
		"# that is made from the choices on the Web server page.\n" +
		"caddy_opts=\"--config " + filepath.Join(p.Web, configFile) + " --adapter caddyfile\"\n"
}

// saved is a copy of a file as it was before a change, for a rollback, and
// the group that put gives the file when it is restored.
type saved struct {
	path, group string
	body        []byte
	mode        fs.FileMode
	was         bool
}

func save(path, group string) saved {
	s := saved{path: path, group: group}
	if info, err := os.Stat(path); err == nil {
		if body, err := os.ReadFile(path); err == nil {
			s.body, s.mode, s.was = body, info.Mode().Perm(), true
		}
	}
	return s
}

func (s saved) restore() {
	if !s.was {
		_ = os.Remove(s.path)
		return
	}
	_ = put(s.path, s.body, s.mode, s.group)
}

// keep writes a file as put does, unless it already has that content.
func keep(path string, body []byte, mode fs.FileMode) error {
	if have, err := os.ReadFile(path); err == nil && bytes.Equal(have, body) {
		return nil
	}
	return put(path, body, mode, "")
}

// put writes a file atomically: the data is synced to disk before the file
// is renamed into place. It sets the mode and, if group is not empty, the
// group.
func put(path string, body []byte, mode fs.FileMode, group string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	fresh := path + ".new"
	_ = os.Remove(fresh)
	file, err := os.OpenFile(fresh, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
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
