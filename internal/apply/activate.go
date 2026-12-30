package apply

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

// Every change to the web server takes one path: the Web server page's
// choices, a certificate an Administrator installed, or one the ACME client
// renewed. The new files are staged and validated by Caddy before anything in
// force is touched; the files in force are copied to the journal; the new
// ones are put in place, Caddy is restarted, and a connection proves that it
// serves them. Then the change is kept, or the journal's files are restored.
//
// The journal is one folder, readable by root only, holding the files as
// they were before the change. A run that finds it without a deadline was
// interrupted and restores them. A change that can shut a browser out keeps
// its journal with a deadline: kept once a browser confirms it over a new
// connection, undone at the first run after the deadline. Locally, deleting
// the request file is the way back to the defaults (docs/design/web-server.md).
const (
	stageDir    = "stage"
	journalDir  = "journal"
	journalFile = "journal.json"
)

// journal records a change that is not kept yet.
type journal struct {
	// Serial is the request that made the change. Deadline is zero until the
	// change is proven, and then set only if it waits for a confirmation.
	Serial   int64     `json:"serial"`
	Deadline time.Time `json:"deadline,omitzero"`
	// Active is the choices in force before the change, and Tried the digest
	// of the change's own, which a run that undoes it remembers.
	Active *system.Web `json:"active,omitempty"`
	Tried  string      `json:"tried"`
	// Files lists the files the change replaced. The copy of the nth file is
	// the journal folder's file named n.
	Files []kept `json:"files"`
}

type kept struct {
	Path  string      `json:"path"`
	Group string      `json:"group,omitempty"`
	Mode  fs.FileMode `json:"mode"`
	Was   bool        `json:"was"`
}

// digest returns a short fingerprint by which a run knows what it tried
// already: choices, which stay the same when another release writes them
// differently, or the configuration that this release writes.
func digest(tried any) string {
	text, _ := json.Marshal(tried)
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:12])
}

// discard ends a change by removing its journal, the record first: a run
// stopped between the two leaves a folder without one, which restores
// nothing.
func discard(p Paths) error {
	dir := filepath.Join(p.Web, journalDir)
	_ = os.Remove(filepath.Join(dir, journalFile))
	return os.RemoveAll(dir)
}

// forgetFailures deletes what the update run recorded of builds of the web
// server that failed here: they may work with what is in force now. A line
// without a cause is from an operator, who holds that build back.
func forgetFailures(p Paths) {
	record := filepath.Join(p.Answers, failedFile)
	text, err := os.ReadFile(record)
	if err != nil {
		return
	}
	held := ""
	for line := range strings.Lines(string(text)) {
		if len(strings.Fields(line)) < 3 {
			held += line
		}
	}
	_ = keep(record, []byte(held), 0o644)
}

func readJournal(p Paths) *journal {
	text, err := os.ReadFile(filepath.Join(p.Web, journalDir, journalFile))
	if errors.Is(err, fs.ErrNotExist) {
		// A folder without its record was left by a run that stopped while
		// it copied the files, before it changed any.
		_ = discard(p)
		return nil
	}
	j := &journal{}
	if err != nil || json.Unmarshal(text, j) != nil {
		// A record that cannot be read gives nothing to restore. The files in
		// force stay, and the verification reports what they serve.
		_ = discard(p)
		return nil
	}
	return j
}

func (j *journal) write(p Paths) error {
	text, err := json.Marshal(j)
	if err != nil {
		return err
	}
	return put(filepath.Join(p.Web, journalDir, journalFile), text, 0o600, "")
}

// begin records the files a change replaces. While an earlier change waits
// for its confirmation, its journal stays: the files to go back to are the
// last confirmed ones, and only a file the earlier change left alone is
// copied now.
func begin(p Paths, st *state, serial int64, choices system.Web, files []kept) (*journal, bool, error) {
	dir := filepath.Join(p.Web, journalDir)
	j := readJournal(p)
	waiting := j != nil
	if j == nil {
		j = &journal{Active: st.Active}
		if err := discard(p); err != nil {
			return nil, false, err
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return nil, false, err
		}
	}
	j.Serial, j.Deadline, j.Tried = serial, time.Time{}, digest(choices)
	for _, file := range files {
		if slices.ContainsFunc(j.Files, func(had kept) bool { return had.Path == file.Path }) {
			continue
		}
		if info, err := os.Stat(file.Path); err == nil {
			body, err := os.ReadFile(file.Path)
			if err != nil {
				return nil, false, err
			}
			file.Mode, file.Was = info.Mode().Perm(), true
			if err := put(filepath.Join(dir, strconv.Itoa(len(j.Files))), body, 0o600, ""); err != nil {
				return nil, false, err
			}
		}
		j.Files = append(j.Files, file)
	}
	// The record is written last: a folder without it holds nothing yet.
	return j, waiting, j.write(p)
}

// restore puts the file back as it was before the change, with its content
// from the copy.
func (k kept) restore(copied []byte) error {
	if !k.Was {
		if err := os.Remove(k.Path); !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	return put(k.Path, copied, k.Mode, k.Group)
}

// inForce returns the choices in force, in the FIPS mode that the web server
// starts in: the one that the options file of its service states. The saved
// state may be lost, or name a mode that ended without a web server.
func (st *state) inForce(p Paths) system.Web {
	choices := system.Defaults().Web
	if st.Active != nil {
		choices = *st.Active
	}
	switch fipsOption(p) {
	case "":
		return choices
	case "off":
		choices.FIPS = ""
		return choices
	}
	return choices.RequireFIPS()
}

// repair makes whole again what the web server starts from: the generated
// configuration, the options file that names it, and in that the FIPS mode if
// it is required. It comes before any change, because undoing one restores
// the files as they were found. The web server may have started without what
// was lost, so it is restarted, and the proof finds out what it then serves.
// The file with the name for the health check needs no restart.
//
// A state older than release 0.24 does not name the choices in force. They
// are the request's if those were answered without a problem.
func (st *state) repair(ctx context.Context, p Paths, tools toolset, request system.Request, unread bool) {
	config := filepath.Join(p.Web, configFile)
	_, lost := os.Stat(config)
	have, _ := os.ReadFile(p.Options)
	if st.Active == nil && lost == nil && !unread && st.Problem == "" && st.Serial == request.Serial {
		st.Active = &request.Web
	}
	choices, named, written := st.inForce(p), strings.Contains(string(have), config), false
	if st.Active != nil {
		_ = keep(filepath.Join(p.Web, hostFile), []byte(checkedHost(choices)+"\n"), 0o644)
	}
	if lost != nil && (named || st.Active != nil) {
		if put(config, []byte(choices.Caddyfile()), 0o644, "") != nil {
			return
		}
		written = true
	}
	if st.Active != nil && (!named || fipsOption(p) == "" && choices.FIPS == system.FIPSRequired) {
		written = put(p.Options, []byte(options(p, choices)), 0o644, "") == nil || written
	}
	if written {
		_, _ = tools.Run(ctx, "rc-service", "caddy", "restart")
	}
}

// undo restores the journal's files and restarts the web server with them,
// and returns how that went, worded to follow a sentence on the page. The
// journal is removed last, once the saved state names the choices restored:
// a run that is stopped halfway, or that could not write a file, leaves it
// for the next run to restore from. The web server is not restarted with
// files of both. A copy that cannot be read leaves all as they are, and the
// configuration goes last: the options file names it until it is restored.
func (st *state) undo(ctx context.Context, p Paths, tools toolset, j *journal) string {
	var failed error
	copies := make([][]byte, len(j.Files))
	for i, file := range j.Files {
		if file.Was && failed == nil {
			copies[i], failed = os.ReadFile(filepath.Join(p.Web, journalDir, strconv.Itoa(i)))
		}
	}
	for i, file := range slices.Backward(j.Files) {
		if failed == nil {
			failed = file.restore(copies[i])
		}
	}
	if failed != nil {
		return " The previous settings are not restored yet: " + reason(failed) + " This is tried again every minute."
	}
	st.Active, st.Pending, st.Checked = j.Active, nil, ""
	// The restart gets its own timeout, because the failure may have been
	// this run's timeout expiring.
	again, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollback)
	defer cancel()
	_, err := tools.Run(again, "rc-service", "caddy", "restart")
	if err == nil {
		err = tools.Healthy(again, checkedHost(st.inForce(p)))
	}
	if st.remember(p) == nil {
		_ = discard(p)
	}
	if err != nil {
		return " The previous settings were restored, but the web server still did not start. Check it from the container's console."
	}
	return " The previous settings were restored."
}

// settle finishes a change that a run before this one left: one that waits
// for its confirmation is kept once a browser confirmed it, and undone
// once its deadline has passed; one that was interrupted is undone. The state
// that an undo saves already says that the change is not tried again.
func (st *state) settle(ctx context.Context, p Paths, tools toolset, request system.Request, now time.Time) {
	st.Pending = nil
	j := readJournal(p)
	switch {
	case j == nil:
	case !j.Deadline.IsZero() && request.Confirm >= j.Serial:
		_ = discard(p)
	case !j.Deadline.IsZero() && now.Before(j.Deadline):
		st.Pending = &system.Pending{Serial: j.Serial, Deadline: j.Deadline}
	default:
		st.Problem, st.Since, st.Tried = "Failed to keep the web server change: no browser confirmed it within "+
			strconv.Itoa(int(system.ConfirmWithin/time.Minute))+" minutes.", now, j.Tried
		if j.Deadline.IsZero() {
			st.Problem = "Failed to apply the web server change: it was interrupted."
		}
		st.Problem += st.undo(ctx, p, tools, j)
	}
}

// apply makes one change along that path and returns why it was not made,
// worded for the page. bundle is a certificate to install, or nil.
// unattended reports a change no browser asked for or waits to confirm: the
// defaults for a removed request file, and a certificate the ACME client
// renewed, which waits until no change is pending.
func (st *state) apply(ctx context.Context, p Paths, tools toolset, choices system.Web, bundle *certs.Bundle, unattended bool, serial int64, now time.Time) string {
	config := filepath.Join(p.Web, configFile)
	wanted := choices.Caddyfile()
	live, _ := os.ReadFile(config)
	have, _ := os.ReadFile(p.Options)
	// FIPS mode that root stated in the options file is a change until the web
	// server is restarted with it.
	same := st.Active == nil || choices.FIPS == st.Active.FIPS
	if string(live) == wanted && string(have) == options(p, choices) && bundle == nil && same {
		// A run that was stopped after it kept a change did not save that
		// these are the choices in force, or what it saved was lost.
		st.Active = &choices
		return ""
	}
	// An installation on the defaults already runs this text, shipped with
	// its release: no restart.
	shipped := st.Active == nil && live == nil && !strings.Contains(string(have), config) && cmp.Or(fipsOption(p), "off") == "off"
	if shipped && bundle == nil && wanted == system.Defaults().Web.Caddyfile() && choices.FIPS == "" {
		return ""
	}

	installed := chainOf(p)
	chain := installed
	if bundle != nil {
		chain = append([]*x509.Certificate{bundle.Leaf}, bundle.Chain...)
	}
	next, err := choices.Resolve(st.Capabilities, first(chain))
	if err != nil {
		return "Failed to apply the web server change: " + reason(err)
	}
	if problem := st.stage(ctx, p, tools, choices, bundle); problem != "" {
		return problem
	}

	files := []kept{{Path: config}, {Path: p.Options}, {Path: filepath.Join(p.Web, hostFile)}}
	if bundle != nil {
		files = append(files, kept{Path: p.Certificate, Group: p.Group}, kept{Path: p.Key, Group: p.Group})
	}
	// A journal that could not be written completely is left as it is: a
	// record that was not replaced still names the files to go back to,
	// and a folder without one is removed by the next run.
	j, waiting, err := begin(p, st, serial, choices, files)
	if err != nil {
		return "Failed to write the files of the web server: " + reason(err)
	}
	// A change that may shut out the browser that asked for it is kept only
	// once a browser confirms it over the new settings. So is every change
	// made while an earlier one waits, unless no browser asked for it.
	confirm := !unattended && (waiting || st.narrows(p, next, installed, chain))
	e := st.expecting(p, tools, choices, next, chain)
	// What is placed now is this release's text for the choices.
	e.Current = true
	problem, down := place(ctx, p, tools, choices, bundle, e.Host)
	if problem == "" && down == nil {
		v := prove(ctx, p, tools, e, now)
		problem = "Failed to apply the web server change: the web server did not serve what was expected. " + v.Problem
		if v.Problem == "" {
			forgetFailures(p)
			if !confirm {
				_ = discard(p)
				st.Active, st.Verified, st.Checked, st.Pending = &choices, &v, mark(p), nil
				return ""
			}
			j.Deadline = now.Add(system.ConfirmWithin)
			if err = j.write(p); err == nil {
				st.Active, st.Verified, st.Checked = &choices, &v, mark(p)
				st.Pending = &system.Pending{Serial: serial, Deadline: j.Deadline}
				return ""
			}
			problem = "Failed to write the files of the web server: " + reason(err)
		}
	}
	restored := st.undo(ctx, p, tools, j)
	if down != nil {
		return "Failed to apply the web server change: the web server did not respond." + restored + " (" + reason(down) + ")"
	}
	return problem + restored
}

// stage writes the new files to the staging folder and has Caddy validate
// them, as the user it runs as, which also proves that it can read the key.
// Nothing in force changes here.
func (st *state) stage(ctx context.Context, p Paths, tools toolset, choices system.Web, bundle *certs.Bundle) string {
	dir := filepath.Join(p.Web, stageDir)
	defer os.RemoveAll(dir)
	certificate, key := p.Certificate, p.Key
	err := os.RemoveAll(dir)
	if bundle != nil && err == nil {
		var cert, private []byte
		if cert, private, err = bundle.PEM(); err == nil {
			certificate, key = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
			err = errors.Join(put(certificate, cert, 0o640, p.Group), put(key, private, 0o640, p.Group))
		}
	}
	config := filepath.Join(dir, configFile)
	if err == nil {
		err = put(config, []byte(choices.CaddyfileWith(certificate, key)), 0o644, "")
	}
	if err != nil {
		return "Failed to write the files of the web server: " + reason(err)
	}
	if out, err := validate(ctx, p, tools, config, choices); err != nil {
		return "Failed to apply the web server change: the web server rejected it and was left unchanged. Web server output: " + lastLine(out)
	}
	return ""
}

// place puts the validated files in force and restarts the web server. It
// returns a problem for a file it could not write, and the cause as down if
// the web server did not start or answer with them.
func place(ctx context.Context, p Paths, tools toolset, choices system.Web, bundle *certs.Bundle, host string) (problem string, down error) {
	err := errors.Join(put(filepath.Join(p.Web, configFile), []byte(choices.Caddyfile()), 0o644, ""), put(p.Options, []byte(options(p, choices)), 0o644, ""))
	if bundle != nil && err == nil {
		var certificate, key []byte
		if certificate, key, err = bundle.PEM(); err == nil {
			err = errors.Join(put(p.Certificate, certificate, 0o640, p.Group), put(p.Key, key, 0o640, p.Group))
		}
	}
	// The host name for the health check, used here and by the update run,
	// which reads it from the file.
	if err = errors.Join(err, put(filepath.Join(p.Web, hostFile), []byte(host+"\n"), 0o644, "")); err != nil {
		return "Failed to write the files of the web server: " + reason(err), nil
	}
	if _, err := tools.Run(ctx, "rc-service", "caddy", "restart"); err != nil {
		return "", err
	}
	return "", tools.Healthy(ctx, host)
}

// narrows reports whether a change may shut out a browser that reached the
// web server before it: the policy refuses a handshake it accepted, or the
// certificate is self-signed or from another authority, which a browser may
// not trust.
func (st *state) narrows(p Paths, next system.Effective, installed, chain []*x509.Certificate) bool {
	// Choices that were kept are put back without a browser, whatever FIPS
	// mode the options file states since.
	kept := st.inForce(p)
	if st.Active != nil {
		kept = *st.Active
	}
	was, err := kept.Resolve(st.Capabilities, first(installed))
	if err != nil || was.Narrows(next) {
		return true
	}
	before, after := first(installed), first(chain)
	if before == after {
		return false
	}
	return before == nil || after == nil || bytes.Equal(after.RawIssuer, after.RawSubject) ||
		!bytes.Equal(after.RawIssuer, before.RawIssuer) || !bytes.Equal(after.AuthorityKeyId, before.AuthorityKeyId)
}

// check proves again that the web server serves what is in force, whenever
// the configuration, the certificate, the program or its process changed,
// when an Administrator asks for it (again), and at least every hour; after
// a failure, every minute until it passes.
// A failure is reported and changes nothing: the web server is never moved
// to a weaker policy to make it pass.
func (st *state) check(ctx context.Context, p Paths, tools toolset, again bool, now time.Time) {
	now = now.Round(0)
	stamp := mark(p)
	if !again && st.Verified != nil && st.Verified.Problem == "" && stamp == st.Checked && now.Sub(st.Verified.At) < time.Hour && !now.Before(st.Verified.At) {
		return
	}
	choices := st.inForce(p)
	chain := chainOf(p)
	next, err := choices.Resolve(st.Capabilities, first(chain))
	v := system.Verification{At: now}
	e := st.expecting(p, tools, choices, next, chain)
	if err != nil {
		v.Problem = "The active settings are no longer supported by the web server: " + reason(err)
	} else if err = tools.Healthy(ctx, e.Host); err != nil {
		// An update run or a person may be restarting the web server, so it
		// is given the time a restart takes before what it serves is judged.
		v.Problem = "The health check through the web server failed: " + reason(err)
	} else {
		v = prove(ctx, p, tools, e, now)
	}
	st.Verified, st.Checked = &v, stamp
}

// prove checks that the installed program is the one that serves, connects to
// it and checks what it serves, in FIPS mode also that its cryptographic
// module runs in approved mode.
func prove(ctx context.Context, p Paths, tools toolset, e expect, now time.Time) system.Verification {
	if problem := misplaced(p); problem != "" {
		return system.Verification{At: now.Round(0), Problem: problem}
	}
	v := tools.Verify(ctx, e)
	v.At = now.Round(0)
	if v.Problem == "" && e.Effective.FIPS {
		v.Checks += 2
		v.Problem = unapproved(ctx, tools, e)
	}
	if v.Problem == "" && e.HTTP3 {
		v.QUIC, v.Problem = reached(ctx, tools, e)
		if v.QUIC != system.QUICUntested {
			v.Checks++
		}
	}
	return v
}

// reached connects to the web server over QUIC, which the root job's own
// client does not speak, and returns system.QUICPassed, system.QUICUntested
// where the server has no client for it, or why the connection failed. The
// client is OpenSSL's, run as a user without privileges and with nothing of
// the request in its command line but arguments: it connects over UDP alone,
// so nothing falls back to TCP, to the loopback address, and completes the
// handshake only with HTTP/3 as the protocol. The certificate it was shown
// must be the installed one. It makes no request, and a connection from this
// server says nothing about UDP port 443 from the network.
func reached(ctx context.Context, tools toolset, e expect) (state, problem string) {
	limited, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if help, _ := tools.Run(limited, "openssl", "s_client", "-help"); !strings.Contains(help, "-quic") {
		return system.QUICUntested, ""
	}
	// A client names no server for an address.
	named := []string{"-servername", e.Host}
	if system.Address(bare(e.Host)) {
		named = []string{"-noservername"}
	}
	// The two dashes end su's own options: BusyBox would read the client's
	// -servername, behind the user, as its own -s.
	out, err := tools.Run(limited, "su", append([]string{"-s", "/bin/sh", "-c",
		`exec openssl s_client -quic -alpn h3 -connect "$@" </dev/null`, "--", "nobody", "sh", e.Address}, named...)...)
	const failed = "HTTP/3 is enabled and advertised, but a QUIC connection to the web server on this server failed: "
	switch block, _ := pem.Decode([]byte(out[max(strings.Index(out, "-----BEGIN CERTIFICATE-----"), 0):])); {
	case limited.Err() != nil:
		return "", failed + "no answer within 10 seconds."
	case err != nil:
		return "", failed + reason(errors.New(cmp.Or(lastLine(out), err.Error())))
	case !strings.Contains(out, "ALPN protocol: h3"):
		return "", failed + "HTTP/3 was not the protocol of the connection."
	case block == nil || !bytes.Equal(block.Bytes, e.Leaf):
		return "", "The web server serves a certificate over QUIC other than the installed one."
	}
	return system.QUICPassed, ""
}

// misplaced returns why the web server's process does not run the installed
// program, or "". A service that refused to restart leaves the earlier program
// running, which passes every other check. The web server is the process that
// its service's supervisor started: any user can run a program by its name.
func misplaced(p Paths) string {
	installed, err := os.Stat(p.Caddy)
	if err != nil {
		return "The web server's program is missing."
	}
	supervisor, _ := os.ReadFile(p.Process)
	lines, _ := filepath.Glob(filepath.Join(p.Processes, "[0-9]*", "status"))
	for _, path := range lines {
		status, _ := os.ReadFile(path)
		if !strings.Contains(string(status), "\nPPid:\t"+strings.TrimSpace(string(supervisor))+"\n") {
			continue
		}
		// The link leads to the program's file, also once it was replaced or
		// deleted. Without one, the process ended meanwhile.
		program, err := os.Stat(filepath.Join(filepath.Dir(path), "exe"))
		if err != nil {
			continue
		}
		if !os.SameFile(installed, program) {
			return "The web server's process runs another program than the installed one."
		}
		return ""
	}
	return "The web server's supervisor has no process."
}

// unapproved returns why the web server's cryptographic module is not known to
// run in its approved mode, or "". Go refuses a TLS 1.3 handshake with
// ChaCha20-Poly1305 alone only in that mode, so the refusal proves that it is
// in force, not only configured. The same client first connects with AES-GCM:
// a client that cannot connect at all, or one that fails for another reason
// than the server's alert handshake_failure (40), proves nothing.
func unapproved(ctx context.Context, tools toolset, e expect) string {
	var groups []string
	for _, group := range e.Effective.Groups {
		groups = append(groups, system.GroupName(group))
	}
	offer := func(suite string) (string, error) {
		limited, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return tools.Run(limited, "openssl", "s_client", "-connect", e.Address, "-servername", bare(e.Host),
			"-tls1_3", "-groups", strings.Join(groups, ":"), "-ciphersuites", suite, "-brief")
	}
	if out, err := offer("TLS_AES_128_GCM_SHA256"); err != nil {
		return "Approved mode was not verified: a TLS 1.3 client that offers AES-GCM failed to connect: " + cmp.Or(lastLine(out), err.Error())
	}
	out, err := offer("TLS_CHACHA20_POLY1305_SHA256")
	switch {
	case err == nil:
		return "A TLS 1.3 client that offers only ChaCha20-Poly1305 connected, so the cryptographic module is not in its approved mode."
	case !strings.Contains(out, "alert number 40"):
		return "Approved mode was not verified: a TLS 1.3 client that offers only ChaCha20-Poly1305 failed without the web server's refusal: " + cmp.Or(lastLine(out), err.Error())
	}
	return ""
}

// checkedHost returns the host under which the web server is asked for the
// health check, as a URL and a Host header name it: the name that it keeps
// for the container's own checks while a hostname requires client
// certificates, and otherwise a name of its first site.
func checkedHost(choices system.Web) string {
	if choices.Guarded() {
		return system.HealthHost
	}
	return siteHost(choices.Sites()[0])
}

// siteHost returns the host under which a site is asked: it answers
// localhost unless it is restricted, and then the first of its names that is
// no IPv6 address. With such addresses alone it is the first, in brackets.
func siteHost(s system.Site) string {
	if len(s.Names) == 0 {
		return "localhost"
	}
	for _, name := range s.Names {
		if !strings.Contains(name, ":") {
			return name
		}
	}
	return "[" + s.Names[0] + "]"
}

// bare returns a host without the brackets of an IPv6 address, as a TLS
// client names it.
func bare(host string) string {
	return strings.Trim(host, "[]")
}

// unassigned returns the first selected address that is none of the
// container's, or "". Caddy validates a configuration that binds such an
// address and then does not start with it.
func unassigned(tools toolset, choices system.Web) string {
	if choices.Listen != system.ListenSelected {
		return ""
	}
	have := tools.Local()
	for _, address := range choices.Addresses {
		if !slices.ContainsFunc(have, func(a netip.Addr) bool { return a.String() == address }) {
			return address
		}
	}
	return ""
}

// expected is what the web server must show for choices whose policy is
// next, serving chain.
func expected(choices system.Web, next system.Effective, chain []*x509.Certificate) expect {
	e := expect{Host: checkedHost(choices), Address: "127.0.0.1:443", Plain: "127.0.0.1:80", Effective: next, HTTP3: choices.HTTP3}
	for _, s := range choices.Sites() {
		e.Sites = append(e.Sites, site{Host: siteHost(s), Staff: s.Staff, Kiosk: s.Kiosk, Clients: s.Clients})
	}
	if len(chain) > 0 {
		e.Leaf = chain[0].Raw
		for _, cert := range chain[1:] {
			e.Chain = append(e.Chain, cert.Raw)
		}
	}
	return e
}

// expecting is expected, and for the certificate the ACME client issued
// last, also the name and the roots it was checked against before it was
// installed, so that every later proof checks it is still trusted.
func (st *state) expecting(p Paths, tools toolset, choices system.Web, next system.Effective, chain []*x509.Certificate) expect {
	e := expected(choices, next, chain)
	live, _ := os.ReadFile(started(p))
	e.Current = string(live) == choices.Caddyfile()
	// Only the container's own addresses are ever connected to: which of
	// them must accept a connection and which must refuse it.
	e.Missing = unassigned(tools, choices)
	for _, address := range tools.Local() {
		at := netip.AddrPortFrom(address, 443).String()
		if choices.Reaches(address) {
			e.Open = append(e.Open, at)
		} else {
			e.Shut = append(e.Shut, at)
		}
	}
	leaf := first(chain)
	if leaf == nil || st.ACME.Certificate == "" || len(leaf.DNSNames) != 1 ||
		certs.Describe(leaf, nil).Fingerprint != st.ACME.Certificate {
		return e
	}
	e.Public = leaf.DNSNames[0]
	if c, why := readACMEConfig(p); why == "" {
		e.Roots = c.Roots
	}
	return e
}

// started returns the configuration that the web server's service starts it
// with: the generated one once the options file names it, and the release's
// until then.
func started(p Paths) string {
	config := filepath.Join(p.Web, configFile)
	if have, _ := os.ReadFile(p.Options); strings.Contains(string(have), config) {
		return config
	}
	return p.Shipped
}

// chainOf reads the installed certificate and its chain, or nothing if the
// file cannot be read.
func chainOf(p Paths) []*x509.Certificate {
	text, err := os.ReadFile(p.Certificate)
	if err != nil {
		return nil
	}
	chain, _ := certs.ReadChain(text)
	return chain
}

func first(chain []*x509.Certificate) *x509.Certificate {
	if len(chain) == 0 {
		return nil
	}
	return chain[0]
}

// mark sums up what the verification depends on: the configuration, the
// options, the certificate, the program and the process that runs it.
func mark(p Paths) string {
	var stamp strings.Builder
	for _, path := range []string{filepath.Join(p.Web, configFile), p.Options, p.Certificate, p.Caddy, p.Process} {
		stamp.WriteString(stampOf(path) + ";")
	}
	return stamp.String()
}
