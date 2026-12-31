package apply

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// A validation that gives no definite answer about a name says nothing about
// it: the name is neither supported nor unsupported, the program is asked
// again after a minute, and a choice of the name is refused with what to do.
// What the same program accepted before stands while it does not answer.
func TestInventoryKeepsWhatTheProgramDidNotAnswer(t *testing.T) {
	t.Parallel()
	const open, refused = "secp256r1mlkem768", "secp384r1mlkem1024"
	b := newBox(t)
	b.vague, b.reject = []string{open}, []string{refused}
	b.run(noon)
	caps := b.desk.Status().Web.Capabilities
	if slices.Contains(caps.Groups, open) || slices.Contains(caps.Groups, refused) || !slices.Equal(caps.Unsure, []string{open}) ||
		caps.Problem != "The web server gave no definite answer about "+open+". It is asked again within two minutes." ||
		!caps.At.IsZero() || caps.State() != system.CapabilitiesStale || len(caps.Suites) != len(system.Suites) {
		t.Fatalf("after a validation without an answer: %+v, want the name open, the other refused, and no time of a complete answer", caps)
	}
	for group, want := range map[string]string{
		open:    "Failed to apply the web server change: Caddy's support for the key exchange group NIST P-256 + ML-KEM-768 is not determined yet. Select Refresh capabilities, then save again.",
		refused: "Failed to apply the web server change: Caddy does not support the key exchange group NIST P-384 + ML-KEM-1024.",
	} {
		choices := system.Defaults().Web
		choices.Groups = []string{"x25519mlkem768", group}
		b.save(choices)
		if ran := b.run(noon.Add(10 * time.Second)); ran != "" || b.desk.Status().Problem != want {
			t.Errorf("the group %s ran %q and reported %q, want no program and %q", group, ran, b.desk.Status().Problem, want)
		}
	}
	asked := b.queries
	if b.run(noon.Add(50 * time.Second)); b.queries != asked {
		t.Errorf("the program was asked again within the minute")
	}
	// The next look gets every answer.
	b.vague = nil
	b.run(noon.Add(time.Minute))
	caps = b.desk.Status().Web.Capabilities
	if b.queries != asked+1 || !slices.Contains(caps.Groups, open) || slices.Contains(caps.Groups, refused) || len(caps.Unsure) != 0 ||
		caps.Problem != "" || !caps.At.Equal(noon.Add(time.Minute)) || caps.State() != system.CapabilitiesConfirmed {
		t.Fatalf("after every answer: %+v after %d looks, want the name accepted and the time of the answer", caps, b.queries-asked)
	}
	if b.run(noon.Add(3 * time.Minute)); b.queries != asked+1 {
		t.Errorf("a program that answered everything was asked again without a request")
	}
	// The same program gives no answer about the name that it refused before:
	// nothing makes that name accepted.
	b.vague, b.reject = []string{refused}, nil
	if err := b.desk.RefreshNow(); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(210 * time.Second))
	if caps = b.desk.Status().Web.Capabilities; slices.Contains(caps.Groups, refused) || !slices.Equal(caps.Unsure, []string{refused}) || !slices.Contains(caps.Groups, open) {
		t.Errorf("no answer about a name that was refused before: %+v, want the name open and not accepted", caps)
	}
	b.reject = []string{refused}
	// The same program, asked again, answers nothing about the name, and then
	// nothing at all: what it accepted is still accepted.
	for i, fault := range []func(){func() { b.vague = []string{open} }, func() { b.broken = true }} {
		fault()
		if err := b.desk.RefreshNow(); err != nil {
			t.Fatal(err)
		}
		b.run(noon.Add(time.Duration(4+i) * time.Minute))
		caps = b.desk.Status().Web.Capabilities
		if !slices.Contains(caps.Groups, open) || slices.Contains(caps.Groups, refused) || len(caps.Unsure) != 0 || caps.Problem == "" ||
			!caps.At.Equal(noon.Add(time.Minute)) || caps.State() != system.CapabilitiesStale || caps.Caddy != "v2.11.9" {
			t.Errorf("fault %d of the same program: %+v, want what it accepted before, the problem, and the time of its last complete answer", i, caps)
		}
	}
	if !strings.HasPrefix(caps.Problem, "Failed to read the web server's capabilities: the web server's validation does not run") {
		t.Errorf("a program whose validation does not run: %q", caps.Problem)
	}
}

// The minute after which a program that left a name open is asked again
// counts in both directions: a clock that was set back does not hold the
// next look back until it has caught up.
func TestInventoryAsksAgainAfterTheClockWasSetBack(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.vague = []string{"secp256r1mlkem768"}
	b.run(noon)
	asked := b.queries
	if b.run(noon.Add(-59 * time.Second)); b.queries != asked {
		t.Errorf("within the minute before its last look, the program was asked %d times more, want not at all", b.queries-asked)
	}
	if b.run(noon.Add(-24 * time.Hour)); b.queries != asked+1 {
		t.Errorf("a day before its last look, the program was asked %d times more, want once", b.queries-asked)
	}
}

// A program that accepts no name of a list has answered nothing that can be
// recorded: the page gets the reason, nothing beyond what Caddy 2.11 accepts
// is assumed, and the program is asked again a minute later.
func TestProgramThatAcceptsNoGroupIsNotRecorded(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.reject = system.Values(system.Groups)
	b.run(noon)
	caps := b.desk.Status().Web.Capabilities
	if want := "Failed to read the web server's capabilities: the web server accepted none of " + strings.Join(b.reject, ", ") + "."; caps.Problem != want ||
		len(caps.Groups) != 0 || len(caps.Suites) != 0 || !caps.At.IsZero() || caps.State() == system.CapabilitiesConfirmed {
		t.Fatalf("a program that refuses every group: %+v, want nothing recorded and the problem %q", caps, want)
	}
	b.reject = nil
	b.run(noon.Add(time.Minute))
	if caps = b.desk.Status().Web.Capabilities; caps.Problem != "" || len(caps.Groups) != len(system.Groups) || caps.State() != system.CapabilitiesConfirmed {
		t.Errorf("the minute after, with a program that accepts every group: %+v, want every group and no problem", caps)
	}
}

// Nothing that another program answered says what a new one accepts. A build
// that accepts both NIST hybrids makes them selectable and selects neither;
// one that accepts some of the names lists exactly those; and one that does
// not answer leaves only what Caddy 2.11 is known to accept.
func TestNewProgramStartsWithoutTheOldOnesAnswers(t *testing.T) {
	t.Parallel()
	hybrids := []string{"secp256r1mlkem768", "secp384r1mlkem1024"}
	has := func(caps system.Capabilities) []string {
		return slices.DeleteFunc(slices.Clone(hybrids), func(name string) bool { return !slices.Contains(caps.Groups, name) })
	}
	b := newBox(t)
	b.reject = hybrids
	b.run(noon)
	if caps := b.desk.Status().Web.Capabilities; len(has(caps)) != 0 || caps.State() != system.CapabilitiesConfirmed {
		t.Fatalf("Alpine's build: %+v, want neither NIST hybrid", caps)
	}
	config, restarts := b.config(), strings.Count(strings.Join(b.ran, "\n"), "restart")

	b.reject = nil
	b.write(b.paths.Caddy, "a build with a validated module\n")
	b.run(noon.Add(time.Minute))
	status := b.desk.Status()
	if caps := status.Web.Capabilities; !slices.Equal(has(caps), hybrids) || caps.State() != system.CapabilitiesConfirmed || !caps.At.Equal(noon.Add(time.Minute)) {
		t.Errorf("a build that accepts both NIST hybrids: %+v, want both selectable", caps)
	}
	if active := status.Web.Active; active == nil || slices.ContainsFunc(hybrids, func(name string) bool { return slices.Contains(active.Groups, name) }) ||
		b.config() != config || strings.Count(strings.Join(b.ran, "\n"), "restart") != restarts || status.Problem != "" {
		t.Errorf("after the build was replaced: %+v in force and %q reported, want the choices and the configuration unchanged, and no restart", active, status.Problem)
	}

	b.reject = hybrids[1:]
	b.write(b.paths.Caddy, "a build that accepts one of the two\n")
	b.run(noon.Add(2 * time.Minute))
	if caps := b.desk.Status().Web.Capabilities; !slices.Equal(has(caps), hybrids[:1]) || caps.State() != system.CapabilitiesConfirmed {
		t.Errorf("a build that accepts one NIST hybrid: %+v, want exactly that one", caps)
	}

	b.reject, b.vague = hybrids[:1], hybrids[1:]
	b.write(b.paths.Caddy, "a build that answers about one only\n")
	b.run(noon.Add(3 * time.Minute))
	if caps := b.desk.Status().Web.Capabilities; len(has(caps)) != 0 || !slices.Equal(caps.Unsure, hybrids[1:]) || !caps.At.IsZero() {
		t.Errorf("a new build without an answer about a name the last build accepted: %+v, want the name open, not accepted", caps)
	}

	b.broken = true
	b.write(b.paths.Caddy, "a build whose validation does not run\n")
	b.run(noon.Add(4 * time.Minute))
	caps := b.desk.Status().Web.Capabilities
	if caps.State() != system.CapabilitiesUnknown || len(caps.Groups) != 0 || caps.Problem == "" || !caps.At.IsZero() ||
		slices.ContainsFunc(hybrids, func(name string) bool { return slices.Contains(caps.Assumed().Groups, name) }) {
		t.Errorf("a new build that does not answer: %+v, want nothing known and the problem", caps)
	}
}

// Refresh capabilities asks a program again whose file did not change, once,
// and Verify now proves again what was proven a minute ago. Neither restarts
// the web server or writes its configuration, and neither is made again by a
// later run, nor by the run that adopts a copied data directory.
func TestVerificationCardRequestsRunOnce(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	config, looks, proofs := b.config(), b.queries, len(b.proved)
	b.run(noon.Add(time.Minute))
	if b.queries != looks || len(b.proved) != proofs {
		t.Fatalf("a run without a request looked %d times and proved %d times", b.queries-looks, len(b.proved)-proofs)
	}
	if err := b.desk.RefreshNow(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.queries != looks+1 || len(b.proved) != proofs || b.desk.Status().Serial != 1 {
		t.Errorf("Refresh capabilities ran %q, looked %d times and proved %d times; want one look, no proof and the request answered",
			ran, b.queries-looks, len(b.proved)-proofs)
	}
	if err := b.desk.VerifyNow(); err != nil {
		t.Fatal(err)
	}
	ran := b.run(noon.Add(3 * time.Minute))
	status := b.desk.Status()
	if ran != "" || b.queries != looks+1 || len(b.proved) != proofs+1 || status.Serial != 2 || status.Web.Verified == nil ||
		!status.Web.Verified.At.Equal(noon.Add(3*time.Minute)) || status.Web.Pending != nil || b.config() != config {
		t.Errorf("Verify now ran %q, looked %d times and proved %d times, and reported %+v; want one proof at that time and nothing changed",
			ran, b.queries-looks-1, len(b.proved)-proofs, status.Web.Verified)
	}
	for minute := 4; minute < 7; minute++ {
		b.run(noon.Add(time.Duration(minute) * time.Minute))
	}
	if b.queries != looks+1 || len(b.proved) != proofs+1 {
		t.Errorf("later runs looked %d times and proved %d times more", b.queries-looks-1, len(b.proved)-proofs-1)
	}

	// The count of requests starts again: the request file is removed and a
	// button pressed before the next run. A serial of the old count does not
	// hide the new request, which is made once.
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	if err := b.desk.RefreshNow(); err != nil {
		t.Fatal(err)
	}
	looks, proofs = b.queries, len(b.proved)
	b.run(noon.Add(10 * time.Minute))
	b.run(noon.Add(11 * time.Minute))
	if b.queries != looks+1 || len(b.proved) != proofs {
		t.Errorf("after the count started again, the root job looked %d times and proved %d times, want one look", b.queries-looks, len(b.proved)-proofs)
	}

	// The data directory is copied to another container, with the request
	// that asks for both.
	if err := b.desk.RefreshNow(); err != nil {
		t.Fatal(err)
	}
	if err := b.desk.VerifyNow(); err != nil {
		t.Fatal(err)
	}
	request := b.read(filepath.Join(b.paths.Data, system.Folder, system.RequestFile))
	other := newBox(t)
	other.run(noon)
	looks, proofs = other.queries, len(other.proved)
	if err := os.RemoveAll(filepath.Join(other.paths.Data, system.Folder)); err != nil {
		t.Fatal(err)
	}
	other.write(filepath.Join(other.paths.Data, system.Folder, system.RequestFile), request)
	other.run(noon.Add(time.Minute))
	other.run(noon.Add(2 * time.Minute))
	if other.queries != looks || len(other.proved) != proofs {
		t.Errorf("a copied request made the root job look %d times and prove %d times, want neither", other.queries-looks, len(other.proved)-proofs)
	}
}

// A new installation runs this release's header. One that an earlier release
// set up, with or without choices of its own, keeps that release's header
// through the upgrade, and still after its request is removed.
func TestUpgradeKeepsTheEarlierHeader(t *testing.T) {
	t.Parallel()
	const year, earlier = `header_up X-Visitor-HSTS "max-age=31536000"`, `header_up X-Visitor-HSTS "` + web.EarlierHSTS + `"`
	fresh := newBox(t)
	fresh.run(noon)
	// It runs the release's configuration, which is the text of the defaults.
	if active := fresh.desk.Status().Web.Active; active == nil || active.HSTS != system.HSTSOn || fresh.config() != "" ||
		strings.Contains(strings.Join(fresh.ran, "\n"), "restart") || !strings.Contains(system.Defaults().Web.Caddyfile(), year) {
		t.Errorf("a new installation: %+v in force with the configuration %q, want one year and the release's configuration", active, fresh.config())
	}

	// What an earlier release's root job left: its state and its answer,
	// neither of which names a header.
	upgraded := func(t *testing.T) *box {
		b := newBox(t)
		b.write(filepath.Join(b.paths.Web, stateFile), `{"serial":0}`+"\n")
		return b
	}
	b := upgraded(t)
	b.run(noon)
	status := b.desk.Status()
	if active := status.Web.Active; active == nil || active.HSTS != "" || !strings.Contains(b.config(), earlier) || status.Problem != "" {
		t.Fatalf("an upgraded installation without choices: %+v in force, problem %q, want the earlier header in its configuration", active, status.Problem)
	}
	if got := b.proved[len(b.proved)-1].Effective.HSTS; got != web.EarlierHSTS {
		t.Errorf("the proof expected the header %q, want the earlier one", got)
	}
	// The service reads the same from the answer, so a setting saved on the
	// page leaves the header.
	choices := b.desk.Request().Web
	choices.HTTP3 = true
	b.save(choices)
	b.run(noon.Add(time.Minute))
	if !strings.Contains(b.config(), earlier) || !strings.Contains(b.config(), "protocols h1 h2 h3") {
		t.Errorf("after another setting was saved, the configuration lacks the earlier header or the setting:\n%s", b.config())
	}
	// Recovery: the request is removed, and the installation is back at its
	// own defaults.
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(2 * time.Minute))
	if !strings.Contains(b.config(), earlier) || strings.Contains(b.config(), "h3") {
		t.Errorf("after the request was removed, the configuration is not the installation's default:\n%s", b.config())
	}
	// The state is lost as well: the answer still says which installation
	// this is.
	if err := os.Remove(filepath.Join(b.paths.Web, stateFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(3 * time.Minute))
	if !strings.Contains(b.config(), earlier) {
		t.Errorf("after the state was lost, the configuration lost the earlier header:\n%s", b.config())
	}
	// Restore defaults is a choice, of this release's defaults.
	b.save(system.Defaults().Web)
	b.run(noon.Add(4 * time.Minute))
	if !strings.Contains(b.config(), year) {
		t.Errorf("after Restore defaults, the configuration lacks this release's header:\n%s", b.config())
	}
}

// A header that the web server does not serve after the change is a change
// that failed: the earlier configuration, and with it the earlier header, is
// back in force, and what is proven from then on is that header.
func TestHeaderChangeThatIsNotServedIsRolledBack(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	before := b.config()
	choices := system.Defaults().Web
	choices.HSTS = system.HSTSOff
	b.save(choices)
	b.run(noon.Add(time.Minute))
	if !strings.Contains(b.config(), `header_up X-Visitor-HSTS "max-age=0"`) || b.serves != b.config() || b.proved[len(b.proved)-1].Effective.HSTS != "max-age=0" {
		t.Fatalf("the header disabled: the configuration or the proof lacks max-age=0:\n%s", b.config())
	}
	choices.HSTS, choices.HSTSAge, choices.HSTSSubdomains = system.HSTSOn, 86400, true
	b.save(choices)
	b.wrong = `The Strict-Transport-Security header over HTTP/1.1 is "max-age=0", not "max-age=86400; includeSubDomains".`
	disabled := b.config()
	b.run(noon.Add(2 * time.Minute))
	status := b.desk.Status()
	if b.config() != disabled || b.serves != disabled || !strings.Contains(status.Problem, b.wrong) || !strings.Contains(status.Problem, "The previous settings were restored") ||
		status.Web.Active == nil || status.Web.Active.HSTS != system.HSTSOff {
		t.Errorf("a header that is not served: %q reported with %+v in force, want the change undone and the earlier header in force", status.Problem, status.Web.Active)
	}
	b.wrong = ""
	if b.config() == before {
		t.Error("the rollback went back further than one change")
	}
}

// Port 80 cannot be closed by a request while certificates are validated on
// it, also when the service wrote such a request all the same: nothing is
// changed, and the reason names both pages.
func TestRootJobRefusesToClosePort80BesideHTTP01(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{Name: acmeName, Method: system.MethodHTTP})
	b.run(noon)
	config := b.config()
	request := b.desk.Request()
	request.Serial++
	request.Web.HTTP = system.HTTPOff
	b.write(filepath.Join(b.paths.Data, system.Folder, system.RequestFile), marshal(t, request))
	ran := b.run(noon.Add(time.Minute))
	status := b.desk.Status()
	if strings.Contains(ran, "restart") || b.config() != config || status.Problem != "Failed to apply the web server change: "+string(system.PortClosed) ||
		status.Web.Active == nil || status.Web.Active.HTTP != "" {
		t.Errorf("a request that closes port 80 beside HTTP-01 ran %q and reported %q, want nothing changed and the reason", ran, status.Problem)
	}
	// Answering challenges only keeps the port open, and is applied.
	request.Serial++
	request.Web.HTTP = system.HTTPChallenges
	b.write(filepath.Join(b.paths.Data, system.Folder, system.RequestFile), marshal(t, request))
	if ran := b.run(noon.Add(2 * time.Minute)); !strings.Contains(ran, "restart") || !strings.Contains(b.config(), "respond 404") || b.desk.Status().Problem != "" {
		t.Errorf("challenges only beside HTTP-01 ran %q and reported %q, want it applied", ran, b.desk.Status().Problem)
	}
}

// The page shows the configuration that the web server started with: the
// root job copies it beside its answer after every run, and takes the copy
// away when there is none to show.
func TestConfigurationInForceIsCopiedForThePage(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.write(b.paths.Shipped, "the release's configuration\n")
	copied := func() string { return b.read(filepath.Join(b.paths.Answers, system.ConfigFile)) }
	// Until the options name the generated configuration, the web server
	// runs the release's.
	published(b.paths)
	if copied() != "the release's configuration\n" || b.desk.Configuration() != copied() {
		t.Errorf("before the first run the copy is %q, want the release's configuration", copied())
	}
	b.run(noon)
	if copied() != "the release's configuration\n" {
		t.Errorf("after the first run of an installation on the defaults the copy is not the release's configuration:\n%s", copied())
	}
	info, err := os.Stat(filepath.Join(b.paths.Answers, system.ConfigFile))
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("the copy: %v, mode %v, want a file the service can read", err, info.Mode().Perm())
	}
	choices := system.Defaults().Web
	choices.HTTP3 = true
	b.save(choices)
	b.run(noon.Add(time.Minute))
	if copied() != b.config() || !strings.Contains(copied(), "protocols h1 h2 h3") {
		t.Errorf("after a change the copy is not the configuration in force:\n%s", copied())
	}
	whole := strings.Repeat("#", system.MaxFile)
	b.write(filepath.Join(b.paths.Web, configFile), whole)
	if published(b.paths); copied() != whole {
		t.Errorf("a configuration of exactly the size limit was not copied")
	}
	b.write(filepath.Join(b.paths.Web, configFile), whole+"#")
	published(b.paths)
	if _, err := os.Stat(filepath.Join(b.paths.Answers, system.ConfigFile)); !os.IsNotExist(err) {
		t.Errorf("a configuration over the size limit was copied: %v", err)
	}
}

// What only this release's configuration does is expected only of it: an
// installation still runs the earlier release's text when the update run
// proves a new build.
func TestProofKnowsWhoseConfigurationRuns(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.write(b.paths.Shipped, system.Defaults().Web.Caddyfile())
	b.run(noon)
	if e := b.proved[len(b.proved)-1]; !e.Current {
		t.Errorf("with this release's configuration in force, the proof expects an earlier release's")
	}
	b.write(b.paths.Shipped, strings.Replace(system.Defaults().Web.Caddyfile(), "header_up", "# header_up", 1))
	if err := b.desk.VerifyNow(); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	if e := b.proved[len(b.proved)-1]; e.Current {
		t.Errorf("with another text in force, the proof expects this release's")
	}
	// The generated configuration, once the options name it.
	choices := system.Defaults().Web
	choices.HTTP3 = true
	b.save(choices)
	b.run(noon.Add(2 * time.Minute))
	if e := b.proved[len(b.proved)-1]; !e.Current || !e.HTTP3 {
		t.Errorf("with the generated configuration in force, the proof expects an earlier release's")
	}
}

// With HTTP/3 on, the proof connects over QUIC with OpenSSL's client, as a
// user without privileges and with the address and the name as arguments
// only. It passes with HTTP/3 as the connection's protocol and the installed
// certificate, says so when OpenSSL has no QUIC client, and fails otherwise.
func TestProofConnectsOverQUIC(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	leaf := []byte("the installed certificate")
	shown := func(der []byte, protocol string) string {
		return "Connecting to 127.0.0.1\nCONNECTED(00000003)\n---\nServer certificate\n" +
			string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) + "---\n" + protocol + "\n---\nCONNECTION ESTABLISHED\nProtocol version: QUICv1\n"
	}
	e := expect{Host: "visitor.example.com", Address: "127.0.0.1:443", Leaf: leaf}
	for _, c := range []struct {
		what, out      string
		fails          bool
		state, problem string
	}{
		{"OpenSSL without a QUIC client", "", false, system.QUICUntested, ""},
		{"a connection with HTTP/3", shown(leaf, "ALPN protocol: h3"), false, system.QUICPassed, ""},
		{"a connection with another protocol", shown(leaf, "No ALPN negotiated"), false, "",
			"HTTP/3 is enabled and advertised, but a QUIC connection to the web server on this server failed: HTTP/3 was not the protocol of the connection."},
		{"another certificate", shown([]byte("another certificate"), "ALPN protocol: h3"), false, "",
			"The web server serves a certificate over QUIC other than the installed one."},
		{"no certificate shown", "ALPN protocol: h3\n", false, "", "The web server serves a certificate over QUIC other than the installed one."},
		{"a connection that failed", "80AB:error:0A000126:SSL routines::unexpected eof while reading\n", true, "",
			"HTTP/3 is enabled and advertised, but a QUIC connection to the web server on this server failed: 80AB:error:0A000126:SSL routines::unexpected eof while reading."},
	} {
		b.quic, b.quicFails, b.ran = c.out, c.fails, nil
		state, problem := reached(context.Background(), b.tools(), e)
		if state != c.state || problem != c.problem {
			t.Errorf("%s: %q, %q; want %q, %q", c.what, state, problem, c.state, c.problem)
		}
		// As BusyBox's su needs it: its own options, two dashes, the user,
		// and then what the shell gets. Behind the user without the dashes,
		// it takes the client's -servername for its own -s.
		want := `su -s /bin/sh -c exec openssl s_client -quic -alpn h3 -connect "$@" </dev/null -- nobody sh 127.0.0.1:443 -servername visitor.example.com`
		if ran := strings.Join(b.ran, "\n"); (c.state != system.QUICUntested) != (ran == want) {
			t.Errorf("%s: ran %q, want %q unless OpenSSL has no QUIC client", c.what, ran, want)
		}
	}
	// A client names no server for an address.
	b.quic, b.quicFails, b.ran = shown(leaf, "ALPN protocol: h3"), false, nil
	e.Host = "192.0.2.5"
	if state, _ := reached(context.Background(), b.tools(), e); state != system.QUICPassed || !strings.HasSuffix(strings.Join(b.ran, "\n"), " sh 127.0.0.1:443 -noservername") {
		t.Errorf("for an address: %q after %q, want it passed without a server name", state, b.ran)
	}

	// The proof makes the connection only with HTTP/3 on, and counts it.
	e.Host = "visitor.example.com"
	for _, c := range []struct {
		what   string
		http3  bool
		out    string
		state  string
		checks int
	}{
		{"HTTP/3 on, without a client", true, "", system.QUICUntested, 9},
		{"HTTP/3 on", true, shown(leaf, "ALPN protocol: h3"), system.QUICPassed, 10},
		{"HTTP/3 off", false, shown(leaf, "ALPN protocol: h3"), "", 9},
	} {
		b.quic, b.ran, e.HTTP3 = c.out, nil, c.http3
		v := prove(context.Background(), b.paths, b.tools(), e, noon)
		if v.QUIC != c.state || v.Checks != c.checks || v.Problem != "" || strings.Contains(strings.Join(b.ran, "\n"), "nobody") != (c.state == system.QUICPassed) {
			t.Errorf("the proof with %s: %+v after %q, want the state %q and %d checks", c.what, v, b.ran, c.state, c.checks)
		}
	}
	b.quic, e.HTTP3 = shown([]byte("another certificate"), "ALPN protocol: h3"), true
	if v := prove(context.Background(), b.paths, b.tools(), e, noon); v.Problem != "The web server serves a certificate over QUIC other than the installed one." || v.QUIC != "" {
		t.Errorf("the proof with another certificate over QUIC: %+v, want it failed", v)
	}
}

// marshal returns a request as the service writes it.
func marshal(t *testing.T, request system.Request) string {
	t.Helper()
	request.Version = system.Format
	text, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}
