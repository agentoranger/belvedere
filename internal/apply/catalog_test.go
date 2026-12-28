package apply

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
)

// everyProvider is what a run asks the client to list every DNS provider:
// one question for each, in the client's order.
func everyProvider() string {
	var asked strings.Builder
	for _, code := range providers(legoLists) {
		asked.WriteString("lego dnshelp --code " + code + "\n")
	}
	return asked.String()
}

// catalogFile is the file that lists the DNS providers for the page.
func (b *box) catalogFile() string { return filepath.Join(b.paths.Answers, system.ProvidersFile) }

// leftovers returns the files in root's folder of answers that a writer left
// under a temporary name.
func (b *box) leftovers() []string {
	b.t.Helper()
	entries, err := os.ReadDir(b.paths.Answers)
	if err != nil {
		b.t.Fatal(err)
	}
	var left []string
	for _, entry := range entries {
		if entry.Name() != system.ProvidersFile && strings.HasPrefix(entry.Name(), system.ProvidersFile) {
			left = append(left, entry.Name())
		}
	}
	return left
}

// A kiosk that never set up Let's Encrypt lists every DNS provider of the
// client for the page in its first minute: each with the name and the
// variables the client prints for it, and without the two that a page cannot
// serve. The client is asked once for each of its programs, so the minute
// after runs no program, and again when the file is gone.
func TestCatalogListsEveryProviderOnceForEachProgram(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	if listed := b.desk.Providers(); listed != nil {
		t.Fatalf("before the first run, the page has %d providers, want none", len(listed))
	}
	b.run(noon)
	if asked, want := b.client(), "lego --version\nlego dnshelp\n"+everyProvider(); asked != want {
		t.Fatalf("the first run asked the client\n%s\nwant\n%s", asked, want)
	}
	for _, code := range []string{"exec", "manual"} {
		if strings.Contains(b.client(), "--code "+code+"\n") || !strings.Contains(legoLists, " "+code+",") {
			t.Errorf("the client lists %s, which a page cannot serve, and the run asked about it or the test's list lacks it", code)
		}
	}
	found := b.desk.Providers()
	if len(found) != listed() || len(found) < 150 {
		t.Fatalf("the page has %d providers, want the %d that the client lists", len(found), listed())
	}
	var codes []string
	names := map[string]string{}
	for _, p := range found {
		codes, names[p.Code] = append(codes, p.Code), p.Name
	}
	if !slices.Equal(codes, providers(legoLists)) {
		t.Errorf("the page has the providers %q, want them in the client's order", codes)
	}
	for code, want := range map[string]string{
		"dnsupdate": "DNS Update (RFC2136)", "cloudflare": "Cloudflare", "route53": "Amazon Route 53",
		"gcloud": "Google Cloud", "acmedns": "Joohoi's ACME-DNS", "httpreq": "HTTP request",
	} {
		if names[code] != want {
			t.Errorf("the provider %s is named %q, want %q", code, names[code], want)
		}
	}
	// The page leaves out the second names of a variable, which the list
	// itself keeps: the client accepts them.
	cloudflare := found[slices.Index(codes, "cloudflare")]
	fields := slices.DeleteFunc(variables(legoSays["cloudflare"]), func(v system.Variable) bool { return strings.HasPrefix(v.About, "Alias to ") })
	if !slices.Equal(cloudflare.Variables, fields) || len(fields) < 5 || !strings.Contains(b.read(b.catalogFile()), `"CLOUDFLARE_DNS_API_TOKEN"`) ||
		!slices.ContainsFunc(cloudflare.Variables, func(v system.Variable) bool { return v.Name == "CF_DNS_API_TOKEN" && !v.Optional }) {
		t.Errorf("the provider cloudflare has the variables %+v, want those the client prints for it, less the aliases", cloudflare.Variables)
	}
	info, err := os.Lstat(b.catalogFile())
	if err != nil || info.Mode() != 0o644 || len(b.leftovers()) != 0 {
		t.Errorf("the list of providers: %v, with mode %v, beside %q; want a file the service can read and no other", err, info.Mode(), b.leftovers())
	}
	if text := b.read(b.catalogFile()); !strings.HasSuffix(text, "]\n") || strings.Count(text, "\n") != 1 || int64(len(text)) > system.MaxFile/2 {
		t.Errorf("the list of providers has %d bytes in %d lines, want one line of at most half of what the service reads", len(text), strings.Count(text, "\n"))
	}
	if k := b.kept(); k.Cataloged != stampOf(b.paths.Lego) || k.Cataloged == "" {
		t.Errorf("the list is kept as written for the program %q, want %q", k.Cataloged, stampOf(b.paths.Lego))
	}

	if ran := b.run(noon.Add(time.Minute)); ran != "" || b.client() != "" {
		t.Errorf("the minute after, the run ran %q and asked the client %q, want no program", ran, b.client())
	}
	if err := os.Remove(b.catalogFile()); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(2 * time.Minute))
	if asked := b.client(); asked != everyProvider() || len(b.desk.Providers()) != listed() {
		t.Errorf("after the list was removed, the run asked the client %q and the page has %d providers; want every provider asked about and listed again",
			asked, len(b.desk.Providers()))
	}
}

// A package upgrade replaces the client's program, and what one program
// listed says nothing about the next: the list is written again.
func TestCatalogIsWrittenAgainAfterAnUpgrade(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	first := b.kept().Cataloged
	b.write(b.catalogFile(), "[]\n")
	b.write(b.paths.Lego, "a newer ACME client\n")
	b.run(noon.Add(time.Minute))
	if asked, want := b.client(), "lego --version\nlego dnshelp\n"+everyProvider(); asked != want {
		t.Errorf("after the upgrade, the run asked the client\n%s\nwant\n%s", asked, want)
	}
	if k := b.kept(); k.Cataloged == first || k.Cataloged != stampOf(b.paths.Lego) || len(b.desk.Providers()) != listed() {
		t.Errorf("after the upgrade, the list is kept as written for %q (before: %q) and the page has %d providers; want the new program's %d",
			k.Cataloged, first, len(b.desk.Providers()), listed())
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.client() != "" {
		t.Errorf("the minute after the upgrade's list, the run ran %q and asked the client %q, want no program", ran, b.client())
	}
}

// The list is whole or not written. A run that is cut short, whose client
// does not answer for one provider, that an Administrator's request
// interrupts, or during which the program is replaced, writes nothing and
// leaves the list that was there; the next run starts again.
func TestCatalogIsWholeOrNotWritten(t *testing.T) {
	t.Parallel()
	until := func(code string) string {
		asked, _, _ := strings.Cut(everyProvider(), "--code "+code+"\n")
		return asked + "--code " + code + "\n"
	}
	for what, cut := range map[string]func(b *box) (heal func()){
		"the client does not answer for a provider": func(b *box) func() {
			b.silent = "cloudflare"
			return func() { b.silent = "" }
		},
		"a request arrives meanwhile": func(b *box) func() {
			b.during = func(line string) {
				if strings.HasSuffix(line, "--code cloudflare") {
					b.announce()
				}
			}
			return func() { b.during = nil }
		},
		"the program is replaced meanwhile": func(b *box) func() {
			b.during = func(line string) {
				if strings.HasSuffix(line, "--code zonomi") {
					b.write(b.paths.Lego, "a newer ACME client\n")
				}
			}
			return func() { b.during = nil }
		},
	} {
		for _, have := range []string{"", "[{\"code\":\"earlier\"}]\n"} {
			b := newBox(t)
			if have != "" {
				b.write(b.catalogFile(), have)
			}
			heal := cut(b)
			b.run(noon)
			stopped := "cloudflare"
			if strings.Contains(what, "replaced") {
				stopped = "zonomi"
			}
			if asked, want := b.client(), "lego --version\nlego dnshelp\n"+until(stopped); asked != want {
				t.Errorf("%s: the run asked the client\n%s\nwant it to stop after %s", what, asked, stopped)
			}
			if _, err := os.Stat(b.catalogFile()); have == "" && !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s: the run left a list: %v, want none", what, err)
			} else if have != "" && b.read(b.catalogFile()) != have {
				t.Errorf("%s: the run changed the list that was there to %q", what, b.read(b.catalogFile()))
			}
			if k := b.kept(); k.Cataloged != "" || len(b.leftovers()) != 0 {
				t.Errorf("%s: the list is kept as written for %q, beside %q; want neither", what, k.Cataloged, b.leftovers())
			}
			heal()
			b.run(noon.Add(time.Minute))
			if asked := b.client(); !strings.HasSuffix(asked, everyProvider()) || len(b.desk.Providers()) != listed() {
				t.Errorf("%s: the next run asked the client %q and the page has %d providers; want every provider asked about and the %d listed",
					what, asked, len(b.desk.Providers()), listed())
			}
		}
	}
}

// The list waits for what it needs: a client whose version this release
// knows, the program that was asked, and a state that can be saved, without
// which the client would be asked about every provider in every minute. A
// client that could not name its providers is asked for them again.
func TestCatalogNeedsAKnownClientAndASavedState(t *testing.T) {
	t.Parallel()
	never := func() bool { return false }
	for what, c := range map[string]struct {
		kept  func(b *box) acmeKept
		save  error
		asked string
		saves int
	}{
		"a client of an unknown version": {kept: func(b *box) acmeKept {
			return acmeKept{Program: stampOf(b.paths.Lego)}
		}},
		"a program that was not asked": {kept: func(b *box) acmeKept {
			return acmeKept{ACMEState: system.ACMEState{Client: "lego 5.5.2"}, Program: "1 1", Providers: providers(legoLists)}
		}},
		"a program that is missing": {kept: func(b *box) acmeKept {
			if err := os.Remove(b.paths.Lego); err != nil {
				b.t.Fatal(err)
			}
			return acmeKept{ACMEState: system.ACMEState{Client: "lego 5.5.2"}, Providers: providers(legoLists)}
		}},
		"a state that cannot be saved": {kept: func(b *box) acmeKept {
			return acmeKept{ACMEState: system.ACMEState{Client: "lego 5.5.2"}, Program: stampOf(b.paths.Lego), Providers: providers(legoLists)}
		}, save: errors.New("read-only file system"), saves: 1},
		"a client that has not named its providers": {kept: func(b *box) acmeKept {
			return acmeKept{ACMEState: system.ACMEState{Client: "lego 5.5.2"}, Program: stampOf(b.paths.Lego)}
		}, asked: "lego dnshelp\n" + everyProvider(), saves: 2},
	} {
		b := newBox(t)
		k, saves := c.kept(b), 0
		k.catalog(context.Background(), b.paths, b.tools(), func() error { saves++; return c.save }, never)
		if asked := b.client(); asked != c.asked || saves != c.saves {
			t.Errorf("with %s, the client was asked %q and the state saved %d times, want %q and %d", what, asked, saves, c.asked, c.saves)
		}
		_, err := os.Stat(b.catalogFile())
		if written := err == nil; written != (c.asked != "") || written != (k.Cataloged != "") {
			t.Errorf("with %s, the list: %v, kept as written for %q; want it written only when the client was asked", what, err, k.Cataloged)
		}
	}

	// A client that still names no provider leaves no list, and no list of
	// nothing.
	b := newBox(t)
	k := acmeKept{ACMEState: system.ACMEState{Client: "lego 5.5.2"}, Program: stampOf(b.paths.Lego)}
	tools := b.tools()
	tools.Run = func(context.Context, string, ...string) (string, error) { return "No providers.\n", nil }
	k.catalog(context.Background(), b.paths, tools, func() error { return nil }, never)
	if _, err := os.Stat(b.catalogFile()); !errors.Is(err, fs.ErrNotExist) || k.Cataloged != "" {
		t.Errorf("a client that names no provider left a list: %v, kept as written for %q; want none", err, k.Cataloged)
	}

	// Something other than a file under the list's name is replaced by it.
	b = newBox(t)
	b.run(noon)
	if err := errors.Join(os.Remove(b.catalogFile()), os.Symlink(b.paths.Lego, b.catalogFile())); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	if info, err := os.Lstat(b.catalogFile()); err != nil || !info.Mode().IsRegular() || b.read(b.paths.Lego) != "the ACME client\n" {
		t.Errorf("a link under the list's name: %v, now %v, and the program it led to reads %q; want the list in its place and the program as it was",
			err, info.Mode(), b.read(b.paths.Lego))
	}
}

// A provider's name is what the first line of the client's help says, and
// nothing when that line reads otherwise; a name is cut to a length a list
// can show.
func TestProviderNameIsReadFromTheFirstLineOfItsHelp(t *testing.T) {
	t.Parallel()
	for out, want := range map[string]string{
		legoSays["dnsupdate"]:                        "DNS Update (RFC2136)",
		legoSays["acmedns"]:                          "Joohoi's ACME-DNS",
		"Configuration for Example.com DNS.\r\nCode": "Example.com DNS",
		"  Configuration for Example  \n":            "Example",
		"Configuration for Example":                  "Example",
		"Configuration for .":                        "",
		"":                                           "",
		"Usage: lego dnshelp\nConfiguration for Example.\n":  "",
		"Configuration of Example.\n":                        "",
		"Configuration for " + strings.Repeat("é", 81) + ".": strings.Repeat("é", 80),
		"Configuration for " + strings.Repeat("é", 80) + ".": strings.Repeat("é", 80),
	} {
		if got := named(out); got != want {
			t.Errorf("the help that begins %.40q names %q, want %q", out, got, want)
		}
	}
}

// The client is installed on a kiosk whose Administrator never opened the
// TLS Certificate page: its providers are listed there before anything is
// saved. Nothing is tested or ordered, and no credentials are handed over.
func TestACMEClientIsInstalledOnAKioskWithoutLetsEncrypt(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	ran := b.run(noon)
	if want := "id -u " + b.paths.ACMEUser + "\nchown " + b.paths.ACMEUser + ":" + b.paths.ACMEUser + " " + b.paths.ACMEHome + ".new\napk add --quiet lego"; ran != want {
		t.Errorf("the first run ran %q, want %q", ran, want)
	}
	status := b.desk.Status().ACME
	if status.Client != "lego 5.5.2" || status.Ready != "" || status.Running || len(b.desk.Providers()) != listed() {
		t.Errorf("after the first run, the client is %q, not ready because %q, running %v, with %d providers listed; want lego 5.5.2 with its %d providers and nothing running",
			status.Client, status.Ready, status.Running, len(b.desk.Providers()), listed())
	}
	if _, err := os.Stat(filepath.Join(b.paths.ACME, updateEnv)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without a hostname, the client has the credentials: %v", err)
	}
	if info, err := os.Stat(b.paths.ACMEHome); err != nil || info.Mode().Perm() != 0o700 {
		t.Errorf("the ACME user's home: %v, want a folder only it may enter", err)
	}
	if ran := b.run(noon.Add(time.Minute)); ran != "" || b.client() != "" {
		t.Errorf("the minute after, the run ran %q and asked the client %q, want no program", ran, b.client())
	}
}

// A package that cannot be fetched is not asked for in every minute: the
// run holds the lock that every change needs while the package manager
// waits for its repository. It is tried again after ten minutes, and at once
// when the time kept is one of a clock that ran ahead.
func TestACMEClientInstallationIsTriedAgainAfterTenMinutes(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	if err := os.Remove(b.paths.Lego); err != nil {
		t.Fatal(err)
	}
	b.offline = true
	const failed = "Failed to install the ACME client: lego (no such package)"
	if ran := b.run(noon); ran != "apk add --quiet lego" || b.desk.Status().ACME.Ready != failed {
		t.Fatalf("offline, the first run ran %q and reports %q; want the installation tried and %q", ran, b.desk.Status().ACME.Ready, failed)
	}
	if k := b.kept(); k.Unfetched != failed || !k.Tried.Equal(noon) || b.desk.Providers() != nil {
		t.Errorf("offline, the failure is kept as %q of %v, and the page has %d providers; want %q of %v and none",
			k.Unfetched, k.Tried, len(b.desk.Providers()), failed, noon)
	}
	for _, later := range []time.Duration{time.Minute, 5 * time.Minute, 10*time.Minute - time.Second} {
		if ran := b.run(noon.Add(later)); ran != "" || b.desk.Status().ACME.Ready != failed {
			t.Errorf("%v after the failure, the run ran %q and reports %q; want no program and the failure still reported", later, ran, b.desk.Status().ACME.Ready)
		}
	}
	if ran := b.run(noon.Add(10 * time.Minute)); ran != "apk add --quiet lego" || !b.kept().Tried.Equal(noon.Add(10*time.Minute)) {
		t.Errorf("ten minutes after the failure, the run ran %q and keeps the time %v; want the installation tried again and its time kept", ran, b.kept().Tried)
	}
	// The clock was ahead when the failure was kept.
	if ran := b.run(noon.Add(9 * time.Minute)); ran != "apk add --quiet lego" {
		t.Errorf("before the time of the kept failure, the run ran %q, want the installation tried", ran)
	}
	b.offline = false
	if ran := b.run(noon.Add(19 * time.Minute)); ran != "apk add --quiet lego" || b.desk.Status().ACME.Ready != "" || len(b.desk.Providers()) != listed() {
		t.Errorf("online again, the run ran %q and reports %q with %d providers listed; want the client installed and its %d providers",
			ran, b.desk.Status().ACME.Ready, len(b.desk.Providers()), listed())
	}
	if k := b.kept(); k.Unfetched != "" || !k.Tried.IsZero() {
		t.Errorf("after the installation, the failure %q of %v is still kept", k.Unfetched, k.Tried)
	}
}
