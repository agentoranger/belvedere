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
// server refuses connections, longer if attempts hit their five-second
// timeout. The request never leaves the container, so the certificate,
// validated before it was installed, is not verified here.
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
