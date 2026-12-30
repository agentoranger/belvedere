package acme

import (
	"context"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/system"
)

// fakeDNS answers the check of the challenge name from fixed records, and
// notes how often it was asked, and the servers and the name of the last
// time.
type fakeDNS struct {
	txt     []string
	err     error
	asked   int
	servers []string
	name    string
}

func (f *fakeDNS) lookup(_ context.Context, servers []string, name string) ([]string, error) {
	f.asked, f.servers, f.name = f.asked+1, servers, name
	return f.txt, f.err
}

var now = time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)

const terms = "https://ca.example.net/terms.pdf"

// job returns a job for DNS-01 through the default provider, whose
// credentials file is in a folder of the test's.
func job(t *testing.T, mode string) Job {
	credentials := filepath.Join(t.TempDir(), "dnsupdate.env")
	write(t, credentials, "# The validation zone's server.\nDNSUPDATE_NAMESERVER=192.0.2.53\nexport DNSUPDATE_TSIG_KEY=\"kiosk-acme\"\n")
	return Job{Mode: mode, Serial: 7, Name: "kiosk.example.net", Terms: terms, Directory: "https://ca.example.net/dir",
		Credentials: credentials, Resolvers: []string{"192.0.2.53:53"}}
}

// write writes a file for a test, or for a case's change of a job, which
// has no test of its own to fail and panics instead.
func write(t *testing.T, path, text string) {
	err := os.WriteFile(path, []byte(text), 0o600)
	switch {
	case err == nil:
	case t == nil:
		panic(err)
	default:
		t.Helper()
		t.Fatal(err)
	}
}

// ran is what the stand-in for lego was given.
type ran struct {
	args, env []string
}

// setup returns tools for a configuration in which every check passes and
// lego issues a certificate, which each test then breaks in one place.
func setup(t *testing.T) (tools, *fakeDNS, *string, *ran) {
	home := t.TempDir()
	dns := &fakeDNS{}
	said, got := "", &ran{}
	return tools{txt: dns.lookup,
		fetch: func(context.Context, string, string) (string, time.Time, error) {
			return terms, now.Add(30 * time.Second), nil
		},
		lego: func(_ context.Context, j Job, env []string) (string, error) {
			got.args, got.env = j.args(), env
			if said != "" {
				return said, errors.New("exit status 1")
			}
			folder := filepath.Join(Folder(home, j.Mode), "certificates")
			if err := os.MkdirAll(folder, 0o700); err != nil {
				return "", err
			}
			return "", os.WriteFile(filepath.Join(folder, CertName(j.Name, j.Key)+".crt"), []byte(j.Mode+" "+now.String()), 0o600)
		},
		now: func() time.Time { return now }}, dns, &said, got
}

func steps(r Result) []string {
	var names []string
	for _, step := range r.Steps {
		names = append(names, step.Name)
	}
	return names
}

// The result of an RFC 2136 order holds nothing but names.
func TestRunPassesEveryCheckAndOrders(t *testing.T) {
	t.Parallel()
	tl, dns, _, got := setup(t)
	r := job(t, ModeTest).run(context.Background(), tl)
	for _, step := range r.Steps {
		if step.Problem != "" {
			t.Errorf("the step %s failed: %s", step.Name, step.Problem)
		}
	}
	if want := []string{"Hostname", "Credentials", "Challenge name", "Certificate authority", "Test order"}; !slices.Equal(steps(r), want) {
		t.Errorf("steps %v, want %v", steps(r), want)
	}
	if r.Problem != "" || r.Terms != terms || r.Mode != ModeTest || r.Name != "kiosk.example.net" || r.Serial != 7 || !r.At.Equal(now) {
		t.Errorf("result %+v", r)
	}
	if want := []string{"DNSUPDATE_NAMESERVER=192.0.2.53", "DNSUPDATE_TSIG_KEY=kiosk-acme"}; !slices.Equal(got.env, want) {
		t.Errorf("lego's variables %q, want %q", got.env, want)
	}
	if args := strings.Join(got.args, " "); !strings.Contains(args, "--dns dnsupdate --dns.resolvers 192.0.2.53:53 --renew-force") {
		t.Errorf("lego's arguments %q", args)
	}
	// The check asks for the challenge name at the resolvers the job names,
	// as lego will, and names none when the job names none.
	if want := []string{"192.0.2.53:53"}; dns.asked != 1 || dns.name != "_acme-challenge.kiosk.example.net" || !slices.Equal(dns.servers, want) {
		t.Errorf("the check asked %d times, last for %q at %q; want once for the challenge name at the job's %q", dns.asked, dns.name, dns.servers, want)
	}
	j := job(t, ModeTest)
	j.Resolvers = nil
	j.run(context.Background(), tl)
	if dns.asked != 2 || len(dns.servers) != 0 {
		t.Errorf("without resolvers of the job's, the check asked %d times, last at %q; want twice, last at none", dns.asked, dns.servers)
	}
}

// A CA that names no subscriber agreement has none to accept: the run goes on
// to the order, and reports that the CA was asked and names none. A CA that
// was not reached, or that names an agreement, is not reported so, or the
// page would offer certificates without the agreement.
func TestRunOrdersFromACAThatNamesNoAgreement(t *testing.T) {
	t.Parallel()
	tl, _, _, _ := setup(t)
	j := job(t, ModeOrder)
	if r := j.run(context.Background(), tl); r.NoTerms || r.Terms != terms {
		t.Errorf("a CA that names an agreement: reported without one: %v, with the agreement %q", r.NoTerms, r.Terms)
	}
	j.Terms = ""
	tl.fetch = func(context.Context, string, string) (string, time.Time, error) { return "", now, nil }
	if r := j.run(context.Background(), tl); r.Problem != "" || !r.NoTerms || r.Terms != "" || !slices.Contains(steps(r), "Order") {
		t.Errorf("a CA that names no agreement: the problem %q, reported without one: %v, steps %v; want an order and the report", r.Problem, r.NoTerms, steps(r))
	}
	tl.fetch = func(context.Context, string, string) (string, time.Time, error) {
		return "", time.Time{}, errors.New("no route to host")
	}
	if r := j.run(context.Background(), tl); r.Problem == "" || r.NoTerms {
		t.Errorf("a CA that was not reached: the problem %q, reported without an agreement: %v", r.Problem, r.NoTerms)
	}
}

// The key type decides which of a name's two certificates is ordered. A job
// without resolvers leaves lego to the system's: the option with an empty
// list would name none.
func TestArgumentsNameTheKeyAndTheResolvers(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, key string
		resolvers []string
		want      string
	}{
		{"the default key", "", []string{"192.0.2.53:53"},
			"--cert.name kiosk.example.net --key-type EC256 --no-random-sleep --dns dnsupdate --dns.resolvers 192.0.2.53:53"},
		{"an RSA key", "rsa3072", []string{"192.0.2.53:53"},
			"--cert.name kiosk.example.net-rsa3072 --key-type RSA3072 --no-random-sleep --dns dnsupdate --dns.resolvers 192.0.2.53:53"},
		{"a P-384 key", "ec384", nil,
			"--cert.name kiosk.example.net-ec384 --key-type EC384 --no-random-sleep --dns dnsupdate"},
		{"no resolvers of the job's", "", nil,
			"--cert.name kiosk.example.net --key-type EC256 --no-random-sleep --dns dnsupdate"},
	} {
		j := Job{Mode: ModeOrder, Name: "kiosk.example.net", Directory: "https://ca.example.net/dir", Key: c.key, Resolvers: c.resolvers}
		if got := strings.Join(j.args(), " "); !strings.HasSuffix(got, c.want) {
			t.Errorf("%s: lego's arguments are %q, want them to end in %q", c.name, got, c.want)
		}
	}
}

// The operator is told that a clock more than five minutes off fails the
// check, so a difference of exactly five minutes passes, in either
// direction.
func TestClockMayDifferByFiveMinutes(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		ahead time.Duration // the CA's clock, measured from the container's
		want  string
	}{
		{5 * time.Minute, ""},
		{-5 * time.Minute, ""},
		{5*time.Minute + time.Second, "clock differs from the certificate authority's by -5m1s"},
		{-5*time.Minute - time.Second, "clock differs from the certificate authority's by 5m1s"},
	} {
		tl, _, _, _ := setup(t)
		tl.fetch = func(context.Context, string, string) (string, time.Time, error) {
			return terms, now.Add(c.ahead), nil
		}
		r := job(t, ModeOrder).run(context.Background(), tl)
		if (r.Problem == "") != (c.want == "") || !strings.Contains(r.Problem, c.want) {
			t.Errorf("a CA whose clock is %v ahead: the run ended with %q, want %q", c.ahead, r.Problem, c.want)
		}
	}
}

// lego gets each value as a shell would give it after reading the file, so
// a pair of quotes around a value is no part of it, also around an empty
// one. A file of exactly 16 KB is not larger than 16 KB.
func TestVariablesAreReadAsAShellWould(t *testing.T) {
	t.Parallel()
	line := "TOKEN=x\n"
	dir := t.TempDir()
	for _, c := range []struct {
		name, text string
		want       []string
		problem    string
	}{
		{"an empty value in double quotes", `TOKEN=""`, []string{"TOKEN="}, ""},
		{"an empty value in single quotes", "TOKEN=''", []string{"TOKEN="}, ""},
		{"a value that is one quote", `TOKEN="`, []string{`TOKEN="`}, ""},
		{"a file of 16 KB", line + strings.Repeat("#", 16<<10-len(line)), []string{"TOKEN=x"}, ""},
		{"a file of 16 KB and one byte", line + strings.Repeat("#", 16<<10+1-len(line)), nil, "it is larger than 16 KB"},
	} {
		path := filepath.Join(dir, c.name+".env")
		write(t, path, c.text)
		got, err := readVariables(path, func(string) bool { return true })
		if !slices.Equal(got, c.want) || (err == nil) != (c.problem == "") || err != nil && err.Error() != c.problem {
			t.Errorf("%s: got %q and %v, want %q and the error %q", c.name, got, err, c.want, c.problem)
		}
	}
}

// What an Administrator entered reaches lego as it was entered: the root job
// writes the file with system.Credentials.File, and every value that the
// page accepts comes out of it whole, also one in quotes of its own, and
// also in the largest file that is accepted.
func TestEnteredCredentialsReachLegoAsEntered(t *testing.T) {
	t.Parallel()
	values := map[string]string{
		"A_PLAIN": "t0ken", "B_DOUBLE": `"quoted"`, "C_SINGLE": `'quoted'`, "D_ONE_QUOTE": `"`, "E_INSIDE": `a"b'c`, "F_MIXED": `"a'`,
		"G_SIGNS": `p@ss=word #no comment $HOME \n \\`, "H_SPACE": "two words", "I_EXPORT": "export X=1", "J_TEXT": "clé", "K_EQUALS": "=",
	}
	var declared []system.Variable
	var want []string
	for name, value := range values {
		declared, want = append(declared, system.Variable{Name: name}), append(want, name+"="+value)
	}
	slices.Sort(want)
	entered := system.Credentials{Provider: "cloudflare", Values: values}
	if err := entered.Check(declared); err != nil {
		t.Fatalf("the page refuses a value of this test: %v", err)
	}
	j := Job{Provider: "cloudflare", Credentials: filepath.Join(t.TempDir(), "cloudflare.env")}
	write(t, j.Credentials, string(entered.File()))
	if env, problem := j.environment(); problem != "" || !slices.Equal(env, want) {
		t.Errorf("lego's variables %q with the problem %q, want %q", env, problem, want)
	}

	longest := strings.Repeat("x", system.MaxValue)
	full := system.Credentials{Provider: "cloudflare", Values: map[string]string{"A": longest, "B": longest, "C": longest, "D": ""}}
	full.Values["D"] = strings.Repeat("x", system.MaxCredentials-len(full.File()))
	if err := full.Check([]system.Variable{{Name: "A"}, {Name: "B"}, {Name: "C"}, {Name: "D"}}); err != nil || len(full.File()) != system.MaxCredentials {
		t.Fatalf("the largest credentials have %d bytes and the page says %v, want %d bytes accepted", len(full.File()), err, system.MaxCredentials)
	}
	write(t, j.Credentials, string(full.File()))
	if env, problem := j.environment(); problem != "" || len(env) != 4 || env[0] != "A="+full.Values["A"] {
		t.Errorf("the largest credentials that the page accepts: %d variables with the problem %q, want 4 and none", len(env), problem)
	}
}

// A variable that the run refuses in a provider's file is none that the page
// offers a field for, or an Administrator could enter what stops every order.
func TestVariablesTheRunRefusesAreNotOffered(t *testing.T) {
	t.Parallel()
	j := Job{Provider: "cloudflare", Credentials: filepath.Join(t.TempDir(), "cloudflare.env")}
	for name, taken := range map[string]bool{"CF_DNS_API_TOKEN": true, "PATHS": true, "HOMEPAGE": true, "LD": true, "LEGO": true,
		"PATH": false, "HOME": false, "LD_PRELOAD": false, "LD_LIBRARY_PATH": false, "LEGO_SERVER": false, "LEGO_EAB": false, "token": false, "A-B": false,
		strings.Repeat("A", 64): true, strings.Repeat("A", 65): false} {
		write(t, j.Credentials, string(system.Credentials{Values: map[string]string{name: "x"}}.File()))
		_, problem := j.environment()
		if (problem == "") != taken {
			t.Errorf("the run takes the variable %s: %v, with the problem %q; want %v", name, problem == "", problem, taken)
		}
		if system.Settable(name) != taken {
			t.Errorf("the page offers the variable %s: %v, while the run takes it: %v", name, system.Settable(name), taken)
		}
	}
}

// Only an RFC 2136 update has a check in the DNS: HTTP-01, another DNS
// provider and DNS-PERSIST-01 check the hostname, root's files and the CA.
// An account binding becomes lego's own variables.
func TestEachMethodChecksAndRunsItsOwnWay(t *testing.T) {
	t.Parallel()
	binding := filepath.Join(t.TempDir(), "eab.key")
	write(t, binding, "KID=kid-1\nHMAC='c2VjcmV0'\n")
	for _, c := range []struct {
		name, method, provider string
		steps                  []string
		args                   string
		env                    []string
	}{
		{"HTTP-01", system.MethodHTTP, "", []string{"Hostname", "Credentials", "Certificate authority", "Order"},
			"--http --http.address 127.0.0.1:81 --email it@example.net",
			[]string{"LEGO_EAB=true", "LEGO_EAB_HMAC=c2VjcmV0", "LEGO_EAB_KID=kid-1"}},
		{"a provider's API", "", "cloudflare", []string{"Hostname", "Credentials", "Certificate authority", "Order"},
			"--dns cloudflare --dns.resolvers 192.0.2.53:53 --email it@example.net",
			[]string{"CF_DNS_API_TOKEN=token", "LEGO_EAB=true", "LEGO_EAB_HMAC=c2VjcmV0", "LEGO_EAB_KID=kid-1"}},
		{"DNS-PERSIST-01", system.MethodPersist, "", []string{"Hostname", "Credentials", "Certificate authority", "Order"},
			"--dns-persist --dns-persist.resolvers 192.0.2.53:53 --email it@example.net",
			[]string{"LEGO_EAB=true", "LEGO_EAB_HMAC=c2VjcmV0", "LEGO_EAB_KID=kid-1"}},
	} {
		tl, dns, _, got := setup(t)
		j := job(t, ModeOrder)
		j.Method, j.Provider, j.Binding, j.Contact, j.Credentials = c.method, c.provider, binding, "it@example.net", ""
		if c.provider != "" {
			j.Credentials = filepath.Join(t.TempDir(), "cloudflare.env")
			write(t, j.Credentials, "CF_DNS_API_TOKEN=token\n")
		}
		r := j.run(context.Background(), tl)
		if r.Problem != "" || !slices.Equal(steps(r), c.steps) || r.Method != c.method || r.Provider != c.provider || dns.asked != 0 {
			t.Errorf("%s: steps %v with %q, as %q %q, after %d questions to the DNS; want %v and no question",
				c.name, steps(r), r.Problem, r.Method, r.Provider, dns.asked, c.steps)
		}
		if args := strings.Join(got.args, " "); !strings.HasSuffix(args, "--no-random-sleep "+c.args) {
			t.Errorf("%s: lego's arguments %q, want them to end in %q", c.name, args, c.args)
		}
		if !slices.Equal(got.env, c.env) {
			t.Errorf("%s: lego's variables %q, want %q", c.name, got.env, c.env)
		}
	}
}

func TestRunStopsAtTheFirstCheckThatFails(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, step, want string
		break_           func(*Job, *tools, *fakeDNS)
	}{
		{"internal name", "Hostname", "only private networks use", func(j *Job, _ *tools, _ *fakeDNS) { j.Name = "kiosk.corp" }},
		{"no credentials", "Credentials", "The file dnsupdate.env cannot be used: it cannot be read", func(j *Job, _ *tools, _ *fakeDNS) {
			_ = os.Remove(j.Credentials)
		}},
		{"a variable that is lego's own", "Credentials", "line 1 does not set a variable it may set", func(j *Job, _ *tools, _ *fakeDNS) {
			write(nil, j.Credentials, "LEGO_SERVER=https://elsewhere.example.net\n")
		}},
		{"a line that is no variable", "Credentials", "line 2 does not set", func(j *Job, _ *tools, _ *fakeDNS) {
			write(nil, j.Credentials, "DNSUPDATE_NAMESERVER=192.0.2.53\nnot a variable\n")
		}},
		{"a name in lower case", "Credentials", "line 1 does not set a variable it may set", func(j *Job, _ *tools, _ *fakeDNS) {
			write(nil, j.Credentials, "dnsupdate_nameserver=192.0.2.53\n")
		}},
		{"a binding without its key", "Credentials", "must set KID and HMAC", func(j *Job, _ *tools, _ *fakeDNS) {
			j.Binding = filepath.Join(filepath.Dir(j.Credentials), "eab.key")
			write(nil, j.Binding, "KID=a\nKID=b\n")
		}},
		{"a binding that sets its identifier twice", "Credentials", "must set KID and HMAC", func(j *Job, _ *tools, _ *fakeDNS) {
			j.Binding = filepath.Join(filepath.Dir(j.Credentials), "eab.key")
			write(nil, j.Binding, "KID=a\nHMAC=b\nKID=c\n")
		}},
		{"no name server", "Credentials", "The file dnsupdate.env does not set DNSUPDATE_NAMESERVER.", func(j *Job, _ *tools, _ *fakeDNS) {
			write(nil, j.Credentials, "DNSUPDATE_TSIG_KEY=kiosk-acme\n")
		}},
		{"a name server without a value", "Credentials", "The file dnsupdate.env does not set DNSUPDATE_NAMESERVER.", func(j *Job, _ *tools, _ *fakeDNS) {
			write(nil, j.Credentials, "DNSUPDATE_NAMESERVER=\nDNSUPDATE_TSIG_KEY=kiosk-acme\n")
		}},
		{"unreadable TXT", "Challenge name", "The TXT records of _acme-challenge.kiosk.example.net could not be read: timeout",
			func(_ *Job, _ *tools, d *fakeDNS) { d.err = errors.New("timeout") }},
		{"foreign TXT", "Challenge name", "The name _acme-challenge.kiosk.example.net holds a TXT record already, directly or through its CNAME record, which an order would replace. " +
			"If an order of this kiosk that was interrupted left it, delete it. Otherwise point _acme-challenge.kiosk.example.net with a CNAME record at a name that nothing else uses.",
			func(_ *Job, _ *tools, d *fakeDNS) { d.txt = []string{"other"} }},
		{"CA down", "Certificate authority", "could not be reached", func(_ *Job, t *tools, _ *fakeDNS) {
			t.fetch = func(context.Context, string, string) (string, time.Time, error) {
				return "", time.Time{}, errors.New("no route")
			}
		}},
		{"clock", "Certificate authority", "clock differs from the certificate authority's by 10m0s", func(_ *Job, t *tools, _ *fakeDNS) {
			t.fetch = func(context.Context, string, string) (string, time.Time, error) {
				return terms, now.Add(-10 * time.Minute), nil
			}
		}},
		{"new terms", "Certificate authority", "subscriber agreement is https://ca.example.net/v2.pdf",
			func(_ *Job, t *tools, _ *fakeDNS) {
				t.fetch = func(context.Context, string, string) (string, time.Time, error) {
					return "https://ca.example.net/v2.pdf", now, nil
				}
			}},
		{"not accepted", "Certificate authority", "Read it, and accept it", func(j *Job, _ *tools, _ *fakeDNS) { j.Terms = "" }},
	} {
		tl, dns, _, _ := setup(t)
		called := false
		tl.lego = func(context.Context, Job, []string) (string, error) { called = true; return "", nil }
		j := job(t, ModeOrder)
		c.break_(&j, &tl, dns)
		r := j.run(context.Background(), tl)
		last := r.Steps[len(r.Steps)-1]
		if last.Name != c.step || !strings.Contains(r.Problem, c.want) || last.Problem != r.Problem || called {
			t.Errorf("%s: stopped at %s with %q (lego ran: %v), want %s with %q", c.name, last.Name, r.Problem, called, c.step, c.want)
		}
		// A problem with a credentials file never shows its values.
		if strings.Contains(r.Problem, "elsewhere") || strings.Contains(r.Problem, "192.0.2.53\n") {
			t.Errorf("%s: the problem shows a value: %q", c.name, r.Problem)
		}
	}
}

// nameServer is a DNS server on a UDP port of the loopback address, which
// notes the names it was asked for.
type nameServer struct {
	address string
	mu      sync.Mutex
	asked   []string
}

func (s *nameServer) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked)
}

// serveDNS starts a name server that answers every question with the
// response code and one TXT record for each text.
func serveDNS(t *testing.T, code byte, texts ...string) *nameServer {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	s := &nameServer{address: conn.LocalAddr().String()}
	go func() {
		query := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(query)
			if err != nil {
				return
			}
			// After the header of 12 bytes, the question: the name's labels,
			// each after its length, an empty label, the type and the class.
			name, end := "", 12
			for end < n && query[end] != 0 && end+1+int(query[end]) <= n {
				name += string(query[end+1:end+1+int(query[end])]) + "."
				end += 1 + int(query[end])
			}
			if end += 5; end > n {
				continue
			}
			s.mu.Lock()
			s.asked = append(s.asked, name)
			s.mu.Unlock()
			// The query's ID; the flags of a response from a server that
			// resolves, with the code; one question, and the answers.
			answer := append([]byte{query[0], query[1], 0x81, 0x80 | code, 0, 1, 0, byte(len(texts)), 0, 0, 0, 0}, query[12:end]...)
			for _, text := range texts {
				// The question's name by its place in the message, the type
				// TXT, the class IN, 60 seconds, and the text after its length.
				answer = append(answer, 0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, byte(len(text)+1), byte(len(text)))
				answer = append(answer, text...)
			}
			_, _ = conn.WriteTo(answer, from)
		}
	}()
	return s
}

// The response codes of a name server (RFC 1035, section 4.1.1).
const (
	found    = 0
	failed   = 2
	noDomain = 3
)

// The real lookup asks the servers the job names and no other, for the
// absolute name and nothing else. A name without TXT records, or one that
// does not exist, holds no records and is no error; a server that fails is
// followed by the job's next, and named by no error.
func TestLookupAsksTheJobsServers(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	const name = "_acme-challenge.kiosk.example.net"
	once := []string{name + "."}
	texts := []string{"left by another client", "and by a third"}

	holds := serveDNS(t, found, texts...)
	if got, err := lookupTXT(ctx, []string{holds.address}, name); err != nil || !slices.Equal(got, texts) {
		t.Errorf("a name with TXT records: %q and %v, want %q", got, err, texts)
	}
	if asked := holds.names(); !slices.Equal(asked, once) {
		t.Errorf("the job's server was asked for %q, want %q", asked, once)
	}

	for what, code := range map[string]byte{"a name without TXT records": found, "a name that does not exist": noDomain} {
		none := serveDNS(t, code)
		if got, err := lookupTXT(ctx, []string{none.address}, name); err != nil || len(got) != 0 {
			t.Errorf("%s: %q and %v, want no records and no error", what, got, err)
		}
		// A name that were not absolute would be asked for again within the
		// search domain, if the system has one.
		if asked := none.names(); !slices.Equal(asked, once) {
			t.Errorf("%s: the job's server was asked for %q, want %q", what, asked, once)
		}
	}

	fails := serveDNS(t, failed)
	if got, err := lookupTXT(ctx, []string{fails.address, holds.address}, name); err != nil || !slices.Equal(got, texts) {
		t.Errorf("after a server that failed: %q and %v, want the next server's %q", got, err, texts)
	}
	if asked := fails.names(); !slices.Equal(asked, once) {
		t.Errorf("the job's first server was asked for %q, want %q", asked, once)
	}
	if got, err := lookupTXT(ctx, []string{fails.address}, name); err == nil || err.Error() != "server misbehaving" {
		t.Errorf("a server that fails: %q and the error %v, want the error to say only that the server is misbehaving", got, err)
	}

	if resolver(nil) != net.DefaultResolver {
		t.Error("a job without servers does not ask the system's resolver")
	}
}

// lego's last line is the problem, with tokens masked; a rate limit's end
// is kept.
func TestRunReportsWhatLegoSaid(t *testing.T) {
	t.Parallel()
	tl, _, output, _ := setup(t)
	*output = "time=... level=INFO msg=\"obtaining\"\n" +
		`error: one or more domains had a problem: acme: error: 429 :: urn:ietf:params:acme:error:rateLimited :: too many certificates, retry after 2026-12-20 10:11:12 UTC: token "abcdefghijklmnopqrstuvwxyz0123456789"`
	r := job(t, ModeOrder).run(context.Background(), tl)
	if !strings.HasPrefix(r.Problem, "The ACME client failed: error: one or more domains") || strings.Contains(r.Problem, "abcdefghijklmnop") ||
		!strings.Contains(r.Problem, `token "…"`) {
		t.Errorf("problem %q", r.Problem)
	}
	if want := time.Date(2026, 12, 20, 10, 11, 12, 0, time.UTC); !r.RetryAfter.Equal(want) {
		t.Errorf("retry after %v, want %v", r.RetryAfter, want)
	}
	if r.Record != "" {
		t.Error("a failed run asks for a record")
	}
	// An error lego logged is its message, unquoted, with what could be a
	// challenge value or a key masked and the names and words kept.
	for line, want := range map[string]string{
		`time=2026-12-19T17:08:13.769-05:00 level=ERROR msg=Error error="one or more domains had a problem:\n[kiosk.example.net] ` +
			`acme: error: 403 :: urn:ietf:params:acme:error:unauthorized :: Incorrect TXT record \"Q2hhbGxlbmdlVmFsdWVPZkZvcnR5VGhyZWVDaGFyYWN0ZXJz\" ` +
			`found at _acme-challenge.kiosk.example.net"`: `one or more domains had a problem: [kiosk.example.net] acme: error: 403 :: ` +
			`urn:ietf:params:acme:error:unauthorized :: Incorrect TXT record "…" found at _acme-challenge.kiosk.example.net`,
		`time=x level=ERROR msg=Error error="dnsupdate: failed to insert: DNS update failed: server replied: NOTAUTH"`: "dnsupdate: failed to insert: DNS update failed: server replied: NOTAUTH",
		`time=x level=ERROR msg=Error error="cut \"`:            `time=x level=ERROR msg=Error error="cut \"`,
		"key c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0+/== left": "key … left",
		"": "signal: killed",
	} {
		if got := said(line, errors.New("signal: killed"), nil); got != want {
			t.Errorf("said %q\nfrom %q\nwant %q", got, line, want)
		}
	}
	// A long line is cut at 300 characters, not inside one.
	if got := said(strings.Repeat("é. ", 200), errors.New("exit status 1"), nil); len([]rune(got)) != 300 || !utf8.ValidString(got) {
		t.Errorf("a long line is %d characters", len([]rune(got)))
	}
	for _, length := range []int{300, 301} {
		if got := said(strings.Repeat("é", length), errors.New("exit status 1"), nil); len([]rune(got)) != 300 {
			t.Errorf("a line of %d characters is shown as %d, want 300", length, len([]rune(got)))
		}
	}
	if !retryAfter("no limit here").IsZero() {
		t.Error("a retry time without one in the output")
	}
}

// A value that lego was given and repeats in its message is replaced by the
// name of its variable: also a short one, which no pattern takes for a
// token, and one in the form in which an address holds it, since a provider
// may take a credential in the address of a request that lego prints when
// the request fails. A number or a short word stays, or no message that
// holds its letters could be read.
func TestRunNamesAVariableInsteadOfItsValue(t *testing.T) {
	t.Parallel()
	tl, _, output, _ := setup(t)
	j := job(t, ModeOrder)
	write(t, j.Credentials, "DNSUPDATE_NAMESERVER=192.0.2.53\nDNSUPDATE_TSIG_KEY=kiosk\nDNSUPDATE_TSIG_SECRET=s3cr3t+key/9=\nDNSUPDATE_TTL=120\n")
	*output = `time=x level=ERROR msg=Error error="dnsupdate: Post \"https://192.0.2.53/update?key=kiosk&secret=s3cr3t%2Bkey%2F9%3D&ttl=120\": ` +
		`401 for the secret s3cr3t+key/9= after 120 seconds"`
	want := `The ACME client failed: dnsupdate: Post "https://[DNSUPDATE_NAMESERVER]/update?key=kiosk&secret=[DNSUPDATE_TSIG_SECRET]&ttl=120": ` +
		`401 for the secret [DNSUPDATE_TSIG_SECRET] after 120 seconds`
	if r := j.run(context.Background(), tl); r.Problem != want {
		t.Errorf("problem %q\nwant    %q", r.Problem, want)
	}
	for _, c := range []struct {
		name, line, want string
		env              []string
	}{
		{"a value within another one", "the key abcdefgh was refused", "the key [B] was refused", []string{"A=abcdef", "B=abcdefgh"}},
		{"a value that is the name of a variable", "hunter22 and SECRET", "[SECRET] and [A]", []string{"A=SECRET", "SECRET=hunter22"}},
		{"a value of five characters", "the zone alpha", "the zone alpha", []string{"ZONE=alpha"}},
		{"a value of six characters", "the zone alphas", "the zone [ZONE]", []string{"ZONE=alphas"}},
		{"no variables", "nothing to replace", "nothing to replace", nil},
	} {
		if got := hide(c.line, c.env); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// Without the DNS-PERSIST-01 record, lego prints it and fails at its
// prompt, which has no input.
func TestRunReportsTheRecordToPublish(t *testing.T) {
	t.Parallel()
	tl, _, output, _ := setup(t)
	*output = "time=... level=INFO msg=\"dnspersist01: trying to solve the challenge.\"\n" +
		"lego: Please create a TXT record with the following value:\n" +
		"_validation-persist.kiosk.example.net. IN TXT \"letsencrypt.org; accounturi=https://ca.example.net/acct/42\"\r\n" +
		"lego: Press 'Enter' once the record is available.\n" +
		"error: dnspersist01-manual: read stdin: EOF\n"
	j := job(t, ModeTest)
	j.Method, j.Credentials = system.MethodPersist, ""
	r := j.run(context.Background(), tl)
	if want := `_validation-persist.kiosk.example.net TXT "letsencrypt.org; accounturi=https://ca.example.net/acct/42"`; r.Record != want {
		t.Errorf("record %q, want %q", r.Record, want)
	}
	if !strings.HasPrefix(r.Problem, "Publish the DNS record displayed below, then test again.") || r.Steps[len(r.Steps)-1].Name != "Test order" {
		t.Errorf("problem %q", r.Problem)
	}
	for _, out := range []string{"", "_validation-persist.kiosk.example.net. IN TXT \x01bad\n", "other.example.net IN TXT \"x\"\n"} {
		if got := persistRecord(out); got != "" {
			t.Errorf("a record from %q: %q", out, got)
		}
	}
}

func TestNamesAndFolders(t *testing.T) {
	t.Parallel()
	if CertName("kiosk.example.net", "") != "kiosk.example.net" || CertName("kiosk.example.net", "rsa3072") != "kiosk.example.net-rsa3072" {
		t.Error("certificate names")
	}
	if Folder("/h", ModeTest) == Folder("/h", ModeOrder) || Folder("/h", ModeOrder) != "/h/production" {
		t.Error("folders")
	}
}

// A lock held by a run is seen, and a lock left by a run that ended is not.
func TestRunningSeesTheLock(t *testing.T) {
	t.Parallel()
	home, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer home.Close()
	if Running(home) {
		t.Error("running without a lock file")
	}
	lock, err := home.OpenFile(LockFile, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if Running(home) {
		t.Error("running with a lock nobody holds")
	}
	if err := lockFile(lock); err != nil {
		t.Fatal(err)
	}
	if !Running(home) {
		t.Error("not running while the lock is held")
	}
	lock.Close()
	if Running(home) {
		t.Error("running after the lock was released")
	}
}

// The directory is read with the configured authorities only, without
// following a redirect.
func TestFetchReadsTheDirectory(t *testing.T) {
	t.Parallel()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/dir":
			w.Header().Set("Date", "Sat, 19 Dec 2026 09:00:00 GMT")
			_, _ = w.Write([]byte(`{"newNonce":"x","meta":{"termsOfService":"` + terms + `"}}`))
		case "/moved":
			http.Redirect(w, r, "/dir", http.StatusFound)
		default:
			_, _ = w.Write([]byte("not json"))
		}
	}))
	defer server.Close()
	trust := filepath.Join(t.TempDir(), "trust.pem")
	if err := os.WriteFile(trust, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	got, date, err := fetch(context.Background(), server.URL+"/dir", trust)
	if err != nil || got != terms || !date.Equal(now) {
		t.Errorf("fetch: %q %v %v", got, date, err)
	}
	for path, want := range map[string]string{"/moved": "answered 302", "/other": "not valid"} {
		if _, _, err := fetch(context.Background(), server.URL+path, trust); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	// Without the authority, the system's do not trust the test server.
	if _, _, err := fetch(context.Background(), server.URL+"/dir", ""); err == nil {
		t.Error("an untrusted directory was read")
	}
	if _, _, err := fetch(context.Background(), server.URL+"/dir", filepath.Join(t.TempDir(), "none.pem")); err == nil {
		t.Error("a missing trust file was accepted")
	}
}
