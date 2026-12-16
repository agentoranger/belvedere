// Command driver simulates everything around the kiosk in the lab's
// end-to-end run. It runs in the builder and is never part of a release.
//
//	driver idp                          the stand-in for Entra ID, until stopped
//	driver directory                    the stand-in for Active Directory, until stopped
//	driver mail                         the stand-in for an SMTP server, until stopped
//	driver repository                   the repository over HTTP, open to anyone, until stopped
//	driver syslog                       the stand-in for a syslog collector, until stopped
//	driver play SCENE KIOSK [ARGUMENT ...]  an admin's browser and a lobby tablet
//
// KIOSK is the address of the kiosk container. The driver connects to it
// under the host name in its certificate, and trusts only the lab's CA. A
// scene that finds a problem prints it and exits with status 1.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the builder may have no time zone database

	"github.com/agentoranger/belvedere/internal/ldaptest"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/smtptest"
	"github.com/agentoranger/belvedere/internal/syslogtest"
)

// The lab's fixed names. scripts/lab/e2e-builder.sh creates the paths and
// hosts they refer to.
const (
	lab       = "/srv/e2e"
	kioskHost = "visitor.lab.test"
	idpHost   = "idp.lab.test"
	idpPort   = "8443"
	// repositoryPort serves the repository without a deploy key.
	repositoryPort = "8080"
	adServer       = "ad.lab.test"
	zone           = "America/New_York"

	guest = "Ada Lovelace"
	// An expected guest, registered by a Host, who checks in without typing
	// their details.
	expectedGuest = "Margaret Hamilton"
	ndaText       = "The lab's agreement: what a guest sees here stays here."
)

func main() {
	switch {
	case len(os.Args) == 2 && os.Args[1] == "idp":
		idp()
	case len(os.Args) == 2 && os.Args[1] == "repository":
		repository()
	case len(os.Args) == 2 && os.Args[1] == "directory":
		directory()
	case len(os.Args) == 2 && os.Args[1] == "mail":
		mailServer()
	case len(os.Args) == 2 && os.Args[1] == "syslog":
		collector()
	case len(os.Args) >= 4 && os.Args[1] == "play":
		play(os.Args[2], os.Args[3], os.Args[4:])
	default:
		fail("usage: driver idp | driver directory | driver mail | driver repository | driver play SCENE KIOSK [ARGUMENT ...]")
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "driver: "+format+"\n", args...)
	os.Exit(1)
}

func must(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func want(ok bool, format string, args ...any) {
	if !ok {
		fail(format, args...)
	}
}

func say(format string, args ...any) {
	fmt.Printf("driver: "+format+"\n", args...)
}

// state reads a file that the run keeps between scenes, and keep writes
// one.
func state(name string) string {
	body, err := os.ReadFile(filepath.Join(lab, "state", name))
	must(err)
	return string(body)
}

func keep(name, body string) {
	must(os.WriteFile(filepath.Join(lab, "state", name), []byte(body), 0o600))
}

// repository serves the lab's repository without authentication, like a
// public repository. It serves the files as they are on disk, which is all
// a fetch over the dumb HTTP protocol needs.
func repository() {
	files := http.FileServer(http.Dir(filepath.Join(lab, "visitor.git")))
	server := &http.Server{Addr: ":" + repositoryPort, Handler: http.StripPrefix("/visitor.git/", files), ReadHeaderTimeout: 5 * time.Second}
	must(server.ListenAndServe())
}

// entraAddress is the base URL of the stand-in for Entra ID and its tenant.
var entraAddress = "https://" + net.JoinHostPort(idpHost, idpPort)

// idp serves the stand-in for Entra ID and its tenant over HTTPS, at the
// two endpoints the kiosk's registration uses as its cloud. It signs in
// every request as the lab's single admin. The registration's certificate
// is the one a scene uploaded, read from the file the scene saved.
func idp() {
	provider, err := oidctest.New(entraTenant, entraClient, "https://"+kioskHost+"/admin/callback")
	must(err)
	provider.Base = entraAddress
	provider.User = entraAdmin
	provider.Name = "Lab Admin"
	provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll, oidctest.SitesSelected}
	// SharePoint has one site, on which the registration has a write grant.
	// The site has the visitor log list as the guide sets it up: these
	// columns and an index on Title. Every write to the list is recorded
	// for the scenes.
	text, moment, number, yesNo := oidctest.TextColumn, oidctest.MomentColumn, oidctest.NumberColumn, oidctest.BooleanColumn
	provider.Sites = []*oidctest.Site{{Host: listHost, Path: listPath, Grant: "write", Lists: []*oidctest.SiteList{{Name: listName, Indexed: true, Columns: map[string]string{
		"VisitSite": text, "CheckedIn": moment, "VisitorName": text, "VisitorCompany": text, "VisitorEmail": text, "VisitHost": text, "VisitPurpose": text,
		"USPerson": yesNo, "NDAVersion": number, "VisitState": text, "VisitEnded": moment, "KioskID": number, "DetailsPurged": yesNo,
	}}}}}
	go func() {
		for seen := 0; ; time.Sleep(200 * time.Millisecond) {
			for _, w := range provider.Writings()[seen:] {
				record(listSink, w)
				seen++
			}
		}
	}()
	// Exchange Online allows the registration to send as the one mailbox.
	// Every accepted message is recorded for the scenes.
	provider.Mailboxes = map[string]bool{mailFrom: true}
	go func() {
		for seen := 0; ; time.Sleep(200 * time.Millisecond) {
			for _, m := range provider.Mail()[seen:] {
				took(graphSink, m.To, m.Message)
				seen++
			}
		}
	}()
	// The Teams app is installed for the lab's admin and for one of the
	// site's people, as a tenant's app setup policy would do. Every
	// accepted notification is recorded for the scenes.
	provider.Installed = map[string]bool{entraAdmin: true, "alan@lab.test": true}
	go func() {
		for seen := 0; ; time.Sleep(200 * time.Millisecond) {
			for _, activity := range provider.Activities()[seen:] {
				record(teamsSink, activity)
				seen++
			}
		}
	}()
	provider.Certificate = func() []byte {
		uploaded, err := os.ReadFile(filepath.Join(lab, "state", entraCertificate))
		if err != nil {
			return nil
		}
		return uploaded
	}
	provider.Groups = map[string][]oidctest.Member{
		entraAdmins: {oidctest.Person(entraAdmin, "Lab Admin")},
		// Hal is in Active Directory too, under the same user principal name.
		entraHosts: {oidctest.Person(adHost+"@lab.test", adHostIs)},
		// One of the site's people is in both directories; one is only here.
		entraSite: {oidctest.Person("alan@lab.test", "Alan Turing"), oidctest.Person("dorothy@lab.test", entraOnly)},
	}
	server := &http.Server{Addr: ":" + idpPort, Handler: provider.Handler(), ReadHeaderTimeout: 5 * time.Second}
	must(server.ListenAndServeTLS(filepath.Join(lab, "pki", "idp.pem"), filepath.Join(lab, "pki", "idp.key")))
}

// The lab's tenant: its ID, its one app registration, the two groups whose
// members may sign in, the group whose members a tablet suggests as hosts,
// and the state file that holds the kiosk's certificate as uploaded to the
// registration. Then the lab's Active Directory: the service account the
// kiosk binds with, the two groups whose members may sign in, a nested group
// inside each, and the groups whose members a tablet suggests.
const (
	entraTenant      = "5ca1ab1e-0000-4000-8000-000000000001"
	entraClient      = "5ca1ab1e-0000-4000-8000-000000000002"
	entraAdmins      = "5ca1ab1e-0000-4000-8000-00000000000a"
	entraHosts       = "5ca1ab1e-0000-4000-8000-00000000000b"
	entraSite        = "5ca1ab1e-0000-4000-8000-00000000000c"
	entraAdmin       = "admin@lab.test"
	entraOnly        = "Dorothy Vaughan"
	entraCertificate = "m365-certificate"

	adBase    = "DC=lab,DC=test"
	adReader  = "CN=svc-visitor,OU=Service," + adBase
	adAdmins  = "CN=Kiosk Admins,OU=Groups," + adBase
	adHosts   = "CN=Kiosk Hosts,OU=Groups," + adBase
	adStaff   = "CN=IT Staff,OU=Groups," + adBase
	adDesk    = "CN=Reception,OU=Groups," + adBase
	adSite    = "CN=Lab Staff,OU=Groups," + adBase
	adCrew    = "CN=Lab Engineers,OU=Groups," + adBase
	adAdmin   = "ann"
	adHost    = "hal"
	adHostIs  = "Hal Host"
	adGuestOf = "Grace Hopper"
)

// directory serves the stand-in for Active Directory over LDAPS, under the
// host name in its certificate. Every user has the lab's shared directory
// password, except the service account, which has its own.
func directory() {
	certificate, err := tls.LoadX509KeyPair(filepath.Join(lab, "pki", "ad.pem"), filepath.Join(lab, "pki", "ad.key"))
	must(err)
	listener, err := tls.Listen("tcp", ":636", &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
	must(err)
	password := state("directory-password")
	person := func(account, name string, groups ...string) ldaptest.Entry {
		return ldaptest.User("CN="+name+",OU=People,"+adBase, account, name, password, groups...)
	}
	ldaptest.Serve(listener,
		ldaptest.User(adReader, "svc-visitor", "The reader", state("reader-password")),
		ldaptest.Group(adAdmins), ldaptest.Group(adHosts), ldaptest.Group(adStaff, adAdmins), ldaptest.Group(adDesk, adHosts),
		// The people the tablet at LAB suggests: a group and a nested group.
		ldaptest.Group(adSite), ldaptest.Group(adCrew, adSite),
		person("alan", "Alan Turing", adSite),
		person("katherine", "Katherine Johnson", adCrew),
		person(adAdmin, "Ann Admin", adStaff),
		person(adHost, adHostIs, adDesk),
		person("grace", adGuestOf, adDesk),
		person("nora", "Nora Nobody"),
	)
	select {}
}

// The lab's mail: the host name of its SMTP server (which listens on the
// STARTTLS submission port), the sender mailbox, the alerts address, the
// front desk address of LAB, and the state files where the stand-ins record
// what they accepted: two for messages, one for Teams notifications.
const (
	mailHost   = "mail.lab.test"
	mailFrom   = "visitors@lab.test"
	mailAlerts = "it@lab.test"
	mailDesk   = "frontdesk@lab.test"
	smtpSink   = "mail-smtp"
	graphSink  = "mail-graph"
	teamsSink  = "teams-told"
)

// taken is a message a stand-in accepted, as a scene reads it: recipient,
// subject and plain text.
type taken struct {
	To, Subject, Text string
}

// record appends an item a stand-in accepted to the file the scenes read,
// as one JSON line.
func record(sink string, taken any) {
	line, err := json.Marshal(taken)
	must(err)
	file, err := os.OpenFile(filepath.Join(lab, "state", sink), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	must(err)
	_, err = file.Write(append(line, '\n'))
	must(err)
	must(file.Close())
}

// took records a message a stand-in accepted.
func took(sink, to string, message []byte) {
	subject, text, err := smtptest.Read(message)
	must(err)
	record(sink, taken{To: to, Subject: subject, Text: text})
}

// noted waits for a Teams notification of a given activity type for a
// user, about a given guest if one is named, and returns it.
func noted(person, kind, guest string) oidctest.Activity {
	var found oidctest.Activity
	eventually(2*time.Minute, func() bool {
		body, _ := os.ReadFile(filepath.Join(lab, "state", teamsSink))
		for line := range strings.Lines(string(body)) {
			var a oidctest.Activity
			if json.Unmarshal([]byte(line), &a) == nil && a.Person == person && a.Kind == kind && (guest == "" || a.Values["guest"] == guest) {
				found = a
				return true
			}
		}
		return false
	}, func() string { return fmt.Sprintf("no notification of the kind %s for %s reached Teams", kind, person) })
	return found
}

// told waits for a message that a stand-in accepted for an address, with a
// subject that contains the given text, and returns it.
func told(sink, to, subject string) taken {
	var found taken
	eventually(2*time.Minute, func() bool {
		body, _ := os.ReadFile(filepath.Join(lab, "state", sink))
		for line := range strings.Lines(string(body)) {
			var m taken
			if json.Unmarshal([]byte(line), &m) == nil && m.To == to && strings.Contains(m.Subject, subject) {
				found = m
				return true
			}
		}
		return false
	}, func() string { return fmt.Sprintf("no message for %s about %q reached %s", to, subject, sink) })
	return found
}

// mailServer serves the stand-in for an SMTP server over STARTTLS, with a
// self-signed certificate. It saves the CA certificate for the scene that
// pastes it into the Notifications page, and records every accepted
// message for the scenes.
func mailServer() {
	server, err := smtptest.Start(":587", smtptest.StartTLS, mailHost)
	must(err)
	keep("mail-ca.pem", string(server.CA()))
	for seen := 0; ; time.Sleep(200 * time.Millisecond) {
		for _, m := range server.Messages()[seen:] {
			took(smtpSink, m.To[0], m.Data)
			seen++
		}
	}
}

// The lab's syslog collector: its host name, and the state file where it
// records the messages it accepted.
const (
	syslogHost = "syslog.lab.test"
	syslogSink = "syslog-took"
)

// collector serves the stand-in for a syslog collector over TLS on the RFC
// 5425 port, with a self-signed certificate. It saves the CA certificate
// for the scene that pastes it into the Auditing page, and records every
// accepted message for the scenes.
func collector() {
	server, err := syslogtest.Start(":6514", syslogtest.TLS, syslogHost)
	must(err)
	keep("syslog-ca.pem", string(server.CA()))
	for seen := 0; ; time.Sleep(200 * time.Millisecond) {
		for _, line := range server.Lines()[seen:] {
			record(syslogSink, line)
			seen++
		}
		want(len(server.Bad()) == 0, "the collector refused what it was sent: %v", server.Bad())
	}
}

// logged waits for a line of the kiosk's log that the collector accepted
// and that contains the given text, and returns it.
func logged(words string) syslogtest.Line {
	var found syslogtest.Line
	eventually(2*time.Minute, func() bool {
		body, _ := os.ReadFile(filepath.Join(lab, "state", syslogSink))
		for text := range strings.Lines(string(body)) {
			var line syslogtest.Line
			if json.Unmarshal([]byte(text), &line) == nil && strings.Contains(line.Text, words) {
				found = line
				return true
			}
		}
		return false
	}, func() string { return fmt.Sprintf("no line of the log with %s reached the collector", words) })
	return found
}

// forwarded tests log forwarding: it is configured on the Auditing page,
// over TLS, to a collector with a private CA. The log line of the save
// itself arrives first, with the kiosk's host name, and the line of the
// Administrator's next action reaches the collector shortly after. The
// scene turns forwarding off at the end.
func forwarded(admin *browser) {
	admin.signIn()
	p := admin.post("/admin/auditing", url.Values{"syslog_way": {"tls"}, "syslog_host": {syslogHost}, "syslog_ca": {state("syslog-ca.pem")}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Settings saved. Forwarding starts with the next log line.`),
		"forwarding the log answers %d: %s", p.StatusCode, p.body)
	line := logged(`"auditing":"save"`)
	want(line.Host == kioskHost && line.App == "belvedere" && line.Secure && line.Priority == 134 && strings.HasPrefix(line.Text, `{"time":"`),
		"the line of the save arrived as %+v", line)
	eventually(time.Minute, func() bool {
		p = admin.get("/admin/auditing")
		return strings.Contains(p.body, "Status: Connected.")
	}, func() string { return "the Auditing page does not say that the collector takes the log:\n" + p.body })
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Verification succeeded."), "the record is not whole:\n%s", p.body)
	logged("/admin/verify")

	p = admin.post("/admin/auditing", url.Values{"syslog_host": {syslogHost}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Settings saved.</p>`), "turning the forwarding off answers %d: %s", p.StatusCode, p.body)
	h, ok := admin.ask()
	want(ok && len(h.Alerts) == 0, "after the log was forwarded an alert stands: %+v", h)
	say("the log reached a collector over TLS, line by line, under the kiosk's name")
}

// The lab's SharePoint: the host and path of the site URL that has the
// visitor log, the list's name, and the state file where the stand-in
// records the writes to the list.
const (
	listHost = "sharepoint.lab.test"
	listPath = "/sites/reception"
	listName = "Visitor Log"
	listSink = "sharepoint-wrote"
)

// written waits for a write to the visitor log list that matches fits, and
// returns it.
func written(what string, fits func(oidctest.Written) bool) oidctest.Written {
	var found oidctest.Written
	eventually(2*time.Minute, func() bool {
		body, _ := os.ReadFile(filepath.Join(lab, "state", listSink))
		for line := range strings.Lines(string(body)) {
			var w oidctest.Written
			if json.Unmarshal([]byte(line), &w) == nil && fits(w) {
				found = w
				return true
			}
		}
		return false
	}, func() string { return "the list in SharePoint never took " + what })
	return found
}

// listed tests the visitor log in SharePoint. It is turned on on the
// Auditing page, which verifies the list before it saves the setting. A
// guest who checks in gets a list item within a minute, with the same
// fields as the visit export, and the check-out updates the item. The
// scene turns the visitor log off at the end and saves the new chain head,
// because it wrote to the record.
func listed(admin *browser, kiosk string) {
	admin.signIn()
	tablet := newBrowser(kiosk, false)
	name, value, _ := strings.Cut(state("tablet"), "=")
	tablet.client.Jar.SetCookies(&url.URL{Scheme: "https", Host: kioskHost, Path: "/"},
		[]*http.Cookie{{Name: name, Value: value, Path: "/", Secure: true}})
	h, ok := admin.ask()
	want(ok && h.NDA != 0, "the status route names no agreement: %+v", h)

	site := "https://" + listHost + listPath
	p := admin.post("/admin/auditing", url.Values{"sharepoint": {"on"}, "sharepoint_site": {site}, "sharepoint_list": {"Guest Book"}})
	want(p.StatusCode == http.StatusBadRequest && strings.Contains(p.body, `role="alert">SharePoint: Site or list not found.`),
		"a list that is not there answers %d: %s", p.StatusCode, p.body)
	p = admin.post("/admin/auditing", url.Values{"sharepoint": {"on"}, "sharepoint_site": {site}, "sharepoint_list": {listName}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Settings saved. List verified.`),
		"turning the visitor log on answers %d: %s", p.StatusCode, p.body)
	p = admin.get("/admin/m365")
	want(strings.Count(p.body, "<td>Granted</td>") == 3 && !strings.Contains(p.body, `class="tag off"`),
		"the registration's permissions with the visitor log on:\n%s", p.body)

	id := visitID()
	p = tablet.json(http.MethodPut, "/api/visits/"+id, map[string]any{
		"nda": h.NDA, "name": "Mae Jemison", "company": "Flight Research", "email": "mae@example.com",
		"host": "Alan Turing", "purpose": "A review", "us_person": true,
	})
	want(p.StatusCode == http.StatusCreated, "the check-in answers %d: %s", p.StatusCode, p.body)
	made := written("the visit's item", func(w oidctest.Written) bool { return w.Made && w.Fields["Title"] == id })
	for column, value := range map[string]any{
		"VisitSite": "LAB", "VisitorName": "Mae Jemison", "VisitorCompany": "Flight Research", "VisitorEmail": "mae@example.com", "VisitHost": "Alan Turing",
		"VisitPurpose": "A review", "USPerson": true, "NDAVersion": float64(h.NDA), "VisitState": "open", "DetailsPurged": false,
	} {
		want(made.Fields[column] == value, "the item's %s is %v: %+v", column, made.Fields[column], made)
	}
	_, ended := made.Fields["VisitEnded"]
	want(made.List == listName && !ended && made.Fields["CheckedIn"] != nil && made.Fields["KioskID"] != nil, "the item was made as %+v", made)

	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout", "", nil)
	want(p.StatusCode/100 == 2, "the check-out answers %d: %s", p.StatusCode, p.body)
	closed := written("the check-out", func(w oidctest.Written) bool {
		return !w.Made && w.Item == made.Item && w.Fields["VisitState"] == "checked out"
	})
	want(len(closed.Fields) == 3 && closed.Fields["VisitEnded"] != nil && closed.Fields["DetailsPurged"] == false, "the check-out changed the item by %+v", closed)
	p = admin.get("/admin/auditing")
	want(strings.Contains(p.body, "Status: No errors."), "the Auditing page does not say that SharePoint takes the visits:\n%s", p.body)
	p = admin.post("/admin/auditing/list", nil)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">List verified.`), "checking the list answers %d: %s", p.StatusCode, p.body)

	p = admin.post("/admin/auditing", url.Values{"sharepoint_site": {site}, "sharepoint_list": {listName}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Settings saved.</p>`), "turning the visitor log off answers %d: %s", p.StatusCode, p.body)
	h, ok = admin.ask()
	want(ok && len(h.Alerts) == 0, "after the visitor log an alert stands: %+v", h)
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Verification succeeded."), "the record is not whole:\n%s", p.body)
	seq, hash := head(p.body)
	keep("head", fmt.Sprintf("%d %s", seq, hash))
	say("a visit was written to the list in SharePoint at its check-in, and its item followed the check-out")
}

// browser is one device: an admin's browser, which follows redirects, or a
// tablet, which returns the redirect response itself.
type browser struct {
	client *http.Client
	// session names the state file that stores the browser's session
	// cookie for its kiosk.
	session string
}

// trust returns a pool that holds only the lab's CA certificate.
func trust() *x509.CertPool {
	pool := x509.NewCertPool()
	want(pool.AppendCertsFromPEM([]byte(readFile(filepath.Join(lab, "pki", "ca.pem")))), "the lab's authority is not a certificate")
	return pool
}

func readFile(path string) string {
	body, err := os.ReadFile(path)
	must(err)
	return string(body)
}

// dialer resolves the lab's two host names: the kiosk's to the kiosk
// address, and the identity provider's to 127.0.0.1.
func dialer(kiosk string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		switch host {
		case kioskHost:
			host = kiosk
		case idpHost:
			host = "127.0.0.1"
		}
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(host, port))
	}
}

func newBrowser(kiosk string, follow bool) *browser {
	jar, err := cookiejar.New(nil)
	must(err)
	client := &http.Client{
		Jar:     jar,
		Timeout: 5 * time.Minute,
		Transport: &http.Transport{
			DialContext:        dialer(kiosk),
			TLSClientConfig:    &tls.Config{RootCAs: trust()},
			ForceAttemptHTTP2:  true,
			DisableCompression: true,
		},
	}
	if !follow {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &browser{client: client, session: "session-" + kiosk}
}

// page is a response with its body already read.
type page struct {
	*http.Response
	body string
}

func (b *browser) do(method, path, contentType string, body io.Reader, header ...string) page {
	p, err := b.try(method, path, contentType, body, header...)
	must(err)
	return p
}

// try sends one request and reads the whole response. While the kiosk's
// service or web server restarts, the request fails. try returns that
// error, and the caller decides whether it is a failure.
func (b *browser) try(method, path, contentType string, body io.Reader, header ...string) (page, error) {
	target := path
	if strings.HasPrefix(path, "/") {
		target = "https://" + kioskHost + path
	}
	req, err := http.NewRequest(method, target, body)
	must(err)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return page{}, err
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(resp.Body)
	return page{Response: resp, body: string(text)}, err
}

// stay returns a copy of the browser, with the same cookies, that does not
// follow redirects.
func (b *browser) stay() *browser {
	client := *b.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{client: &client}
}

func (b *browser) get(path string, header ...string) page {
	return b.do(http.MethodGet, path, "", nil, header...)
}

func (b *browser) post(path string, form url.Values, header ...string) page {
	return b.do(http.MethodPost, path, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()), header...)
}

func (b *browser) json(method, path string, body any) page {
	encoded, err := json.Marshal(body)
	must(err)
	return b.do(method, path, "application/json", bytes.NewReader(encoded))
}

// upload posts a multipart form with a file. parts lists field names and
// values in turn, in order. The value of the field "file" is the path of
// the file to upload.
func (b *browser) upload(path string, parts ...string) page {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] != "file" {
			must(form.WriteField(parts[i], parts[i+1]))
			continue
		}
		part, err := form.CreateFormFile("file", filepath.Base(parts[i+1]))
		must(err)
		_, err = part.Write([]byte(readFile(parts[i+1])))
		must(err)
	}
	must(form.Close())
	return b.do(http.MethodPost, path, form.FormDataContentType(), &body)
}

// health is the response body of the kiosk's status route, /healthz.
type health struct {
	Status  string   `json:"status"`
	Version string   `json:"version"`
	NDA     int64    `json:"nda"`
	Alerts  []string `json:"alerts"`
}

// ask reads the status route. A kiosk that is restarting does not respond,
// and ask then returns false instead of failing the scene.
func (b *browser) ask() (health, bool) {
	var h health
	p, err := b.try(http.MethodGet, "/healthz", "", nil)
	if err != nil || p.StatusCode != http.StatusOK || json.Unmarshal([]byte(p.body), &h) != nil {
		return health{}, false
	}
	return h, true
}

// eventually polls yes once a second until it returns true. If the timeout
// (patience) passes first, it fails the run with the message said returns.
func eventually(patience time.Duration, yes func() bool, said func() string) {
	for deadline := time.Now().Add(patience); !yes(); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			fail("%s", said())
		}
	}
}

// until polls the status route until its response satisfies wanted.
func (b *browser) until(patience time.Duration, what string, wanted func(health) bool) health {
	var h, last health
	eventually(patience, func() bool {
		var ok bool
		if h, ok = b.ask(); ok {
			last = h
		}
		return ok && wanted(h)
	}, func() string {
		return fmt.Sprintf("after %s the kiosk still does not answer %s; its last answer: %+v", patience, what, last)
	})
	return h
}

// The first account that the service creates on a new installation.
const firstAccount, defaultPassword = "admin", "password"

// signIn signs the browser in as the first account, or reuses the session
// an earlier scene saved, as a real browser would. The service rate-limits
// sign-ins to five per name in ten minutes, and the run has more scenes
// than that. The session is saved per kiosk, because the run plays scenes
// at several kiosks at the same time.
func (b *browser) signIn() {
	at := &url.URL{Scheme: "https", Host: kioskHost, Path: "/"}
	if kept, err := os.ReadFile(filepath.Join(lab, "state", b.session)); err == nil {
		b.client.Jar.SetCookies(at, []*http.Cookie{{Name: "__Host-admin", Value: string(kept), Path: "/", Secure: true}})
		if p := b.stay().get("/admin/visits"); p.StatusCode == http.StatusOK {
			return
		}
	}
	b.signInAnew()
	for _, cookie := range b.client.Jar.Cookies(at) {
		if cookie.Name == "__Host-admin" {
			keep(b.session, cookie.Value)
		}
	}
}

// signInAnew signs in with the name and password. If the account still has
// the default password, the browser does what a user must do before any
// other page opens: it sets a new password, the lab's admin password.
func (b *browser) signInAnew() {
	form := func(password string) url.Values {
		return url.Values{"name": {firstAccount}, "password": {password}}
	}
	labs := state("admin-password")
	p := b.stay().post("/admin/login", form(labs))
	want(p.StatusCode == http.StatusSeeOther || p.StatusCode == http.StatusUnauthorized, "the first account's sign-in answers %d: %s", p.StatusCode, p.body)
	if p.StatusCode == http.StatusUnauthorized {
		p = b.stay().post("/admin/login", form(defaultPassword))
		want(p.StatusCode == http.StatusSeeOther, "the first account's sign-in with the default password answers %d: %s", p.StatusCode, p.body)
		for _, path := range []string{"/admin/visits", "/admin/backup", "/admin/users"} {
			p = b.stay().get(path)
			want(p.StatusCode == http.StatusSeeOther && p.Header.Get("Location") == "/admin/account",
				"with the default password, %s answers %d to %q", path, p.StatusCode, p.Header.Get("Location"))
		}
		p = b.post("/admin/account", url.Values{"action": {"password"}, "current": {defaultPassword}, "new": {labs}, "again": {labs}})
		want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Password changed"), "choosing a password answers %d: %s", p.StatusCode, p.body)
		say("the first account signed in with the default password and had to choose its own")
	}
	p = b.get("/admin/visits")
	want(p.StatusCode == http.StatusOK && p.Request.URL.Path == "/admin/visits", "the sign-in ended at %s with %d: %s", p.Request.URL, p.StatusCode, p.body)
}

// signInWithMicrosoft signs a browser in through the identity provider and
// checks that it lands back on the kiosk.
func (b *browser) signInWithMicrosoft() {
	p := b.get("/admin/login/oidc")
	want(p.StatusCode == http.StatusOK && p.Request.URL.Path == "/admin/" && p.Request.URL.Host == kioskHost,
		"the sign-in ended at %s with %d: %s", p.Request.URL, p.StatusCode, p.body)
}

// find returns the submatches of a pattern in a page, HTML-unescaped as a
// browser would show them (for example an escaped + or quote).
func find(body, pattern, what string) []string {
	m := regexp.MustCompile(pattern).FindStringSubmatch(body)
	want(m != nil, "the page does not show %s:\n%s", what, body)
	for i := range m {
		m[i] = html.UnescapeString(m[i])
	}
	return m
}

// head reads the chain head from the Verify page.
func head(body string) (seq int64, hash string) {
	m := find(body, `<dt>Sequence number</dt><dd><code>(\d+)</code></dd>\s*<dt>Hash</dt><dd><code id="head">([0-9a-f]{64})</code>`, "the head of the chain")
	seq, err := strconv.ParseInt(m[1], 10, 64)
	must(err)
	return seq, m[2]
}

func visitID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// backupForm returns the backup page's form with the given schedule, time
// and destination, and every other field empty or at its default.
func backupForm(schedule, at, destination string) url.Values {
	return url.Values{
		"schedule": {schedule}, "time": {at}, "destination": {destination},
		"ssh_host": {""}, "ssh_port": {"22"}, "ssh_user": {""}, "ssh_folder": {""},
		"smb_server": {""}, "smb_share": {""}, "smb_folder": {""}, "smb_user": {""}, "smb_domain": {""},
	}
}

// backedUp waits for the scheduler to complete a backup to the destination.
// It fails as soon as the page shows a failed backup.
func (b *browser) backedUp(destination string, patience time.Duration) {
	eventually(patience, func() bool {
		p := b.get("/admin/backup")
		want(p.StatusCode == http.StatusOK, "the backup page answers %d", p.StatusCode)
		if strings.Contains(p.body, "<dd>Failed: ") {
			fail("the backup failed: %s", find(p.body, `<dd>Failed: ([^<]*)`, "the reason")[1])
		}
		return strings.Contains(p.body, "<dd>Succeeded</dd>") &&
			strings.Contains(strings.ToLower(find(p.body, `<dt>Destination</dt><dd>([^<]*)</dd>`, "the destination")[1]), destination)
	}, func() string {
		return fmt.Sprintf("after %s the scheduler made no backup to %s", patience, destination)
	})
}

func play(scene, kiosk string, args []string) {
	admin := newBrowser(kiosk, true)
	tablet := newBrowser(kiosk, false)
	argument := ""
	if len(args) > 0 {
		argument = args[0]
	}
	switch scene {
	case "health":
		// health KIOSK VERSION ALERTS: waits until the kiosk reports a
		// release of that tag with exactly those alerts ("none" for none).
		want(len(args) == 2, "usage: driver play health KIOSK VERSION ALERTS")
		alerts := []string{}
		if args[1] != "none" {
			alerts = strings.Split(args[1], ",")
		}
		h := admin.until(2*time.Minute, "as "+argument+" with the alerts "+args[1], func(h health) bool {
			return strings.HasPrefix(h.Version, argument+"-") && slices.Equal(h.Alerts, alerts)
		})
		say("the kiosk answers as %s, alerts %v", h.Version, h.Alerts)
	case "setup":
		// The first sign-in of a new installation: a wrong password is
		// refused, and so is the default password once it was changed.
		p := admin.stay().post("/admin/login", url.Values{"name": {firstAccount}, "password": {"not the password"}})
		want(p.StatusCode == http.StatusUnauthorized, "a wrong password answers %d", p.StatusCode)
		admin.signIn()
		p = admin.stay().post("/admin/login", url.Values{"name": {firstAccount}, "password": {defaultPassword}})
		want(p.StatusCode == http.StatusUnauthorized, "the default password still signs in: %d", p.StatusCode)
		p = admin.get("/admin/account")
		want(strings.Contains(p.body, `class="qr"`) && strings.Contains(p.body, `class="key"`), "the account page offers no second factor:\n%s", p.body)
		admin.until(time.Minute, "without the default password's alert", func(h health) bool { return !slices.Contains(h.Alerts, "default_password") })
	case "still":
		// The run's repository gets new commits while this kiosk's scenes
		// run, and those scenes do not test updates, so automatic updates
		// are turned off on this kiosk.
		admin.signIn()
		p := admin.get("/admin/updates")
		want(strings.Contains(p.body, `name="automatic" checked`), "a new installation does not update automatically:\n%s", p.body)
		p = admin.post("/admin/updates", url.Values{"hour": {"2"}, "delay": {"30"}, "day": {"mon"}})
		want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "No updates are installed, including security updates"), "turning the schedule off answers %d", p.StatusCode)
		say("the kiosk does not update by itself")
	case "web":
		webServer(admin, kiosk)
	case "update":
		// update KIOSK VERSION: an update started from the Updates page.
		updates(admin, argument)
	case "sources":
		sources(admin, kiosk)
	case "first":
		first(admin, tablet, kiosk, argument)
	case "told":
		notices(admin, kiosk)
	case "forwarded":
		forwarded(admin)
	case "listed":
		listed(admin, kiosk)
	case "ssh":
		// The public key is now installed on the target, so turning the
		// schedule on produces the first backup within a minute.
		admin.signIn()
		form := backupForm("daily", "00:00", "ssh")
		form.Set("ssh_host", argument)
		form.Set("ssh_user", "backup")
		form.Set("ssh_folder", "backups")
		p := admin.post("/admin/backup", form)
		want(p.StatusCode == http.StatusOK, "saving the schedule answers %d: %s", p.StatusCode, p.body)
		admin.backedUp("ssh", 100*time.Second)
		p = admin.get("/admin/backup")
		want(strings.Contains(p.body, "<code>"+argument+" ") && strings.Contains(p.body, " SHA256:"), "the page does not show the target's host key:\n%s", p.body)
		want(!strings.Contains(p.body, "Scheduled backups are disabled") && !strings.Contains(p.body, "Backups are stored only on this server"),
			"the notice is still shown with a destination set")
		say("a scheduled backup went to %s over SSH", argument)
	case "smb":
		// The scheduled time is the next minute in the site's time zone, so
		// the scheduler itself starts this backup.
		admin.signIn()
		site, err := time.LoadLocation(zone)
		must(err)
		at := time.Now().In(site).Add(time.Minute)
		if at.Second() > 45 {
			at = at.Add(time.Minute)
		}
		form := backupForm("daily", at.Format("15:04"), "smb")
		form.Set("smb_server", argument)
		form.Set("smb_share", "kiosk")
		form.Set("smb_folder", "from-kiosk")
		form.Set("smb_user", "backup")
		form.Set("smb_password", state("smb-password"))
		p := admin.post("/admin/backup", form)
		want(p.StatusCode == http.StatusOK, "saving the destination answers %d: %s", p.StatusCode, p.body)
		want(!strings.Contains(p.body, state("smb-password")), "the page shows the SMB password")
		admin.backedUp("smb", 4*time.Minute)
		h := admin.until(90*time.Second, "without alerts", func(h health) bool { return len(h.Alerts) == 0 })
		say("a backup scheduled for %s went to %s over SMB; alerts %v", at.Format("15:04"), argument, h.Alerts)
	case "download":
		admin.signIn()
		p := admin.get("/admin/backup/download")
		want(p.StatusCode == http.StatusOK && strings.HasPrefix(p.body, "SQLite format 3\x00"),
			"the download answers %d and %d bytes that are no database", p.StatusCode, len(p.body))
		want(strings.Contains(p.Header.Get("Content-Disposition"), "attachment"), "the download is not an attachment")
		say("the download is a database of %d bytes", len(p.body))
	case "restore":
		restore(admin, kiosk, argument)
	case "reset":
		admin.signIn()
		p := admin.post("/admin/backup/reset", url.Values{"confirm": {"not-the-name"}})
		want(p.StatusCode != http.StatusAccepted, "a reset with the wrong name typed was accepted")
		p = admin.post("/admin/backup/reset", url.Values{"confirm": {kioskHost}})
		want(p.StatusCode == http.StatusAccepted, "the reset answers %d: %s", p.StatusCode, p.body)
		admin.until(time.Minute, "with an empty record", func(h health) bool { return h.NDA == 0 })
		admin.signIn()
		p = admin.post("/admin/verify", url.Values{})
		want(strings.Contains(p.body, "Verification succeeded."), "after the reset the record is not whole:\n%s", p.body)
		seq, _ := head(p.body)
		want(seq == 1, "after the reset the chain holds %d events, not the one that says it happened", seq)
		say("the reset left one event, and the service came back by itself")
	default:
		fail("unknown scene %s", scene)
	}
}

// first plays a day at a new installation: the transport checks, an admin
// setting the kiosk up, a guest checking in and out, and the record of the
// visit. It chooses SSH for backups, so that the page shows the public key
// to install on the target. The enrollment rate limit is used up last.
func first(admin, tablet *browser, kiosk, target string) {
	h := admin.until(time.Minute, "healthy", func(h health) bool { return h.Status == "ok" })

	// The transport: HTTP/2 over TLS 1.3 only, the security headers on
	// responses that Caddy proxies, compression by Caddy, and port 80 only
	// redirects.
	p := admin.get("/")
	want(p.ProtoMajor == 2 && p.TLS != nil && p.TLS.Version == tls.VersionTLS13, "the page came over %s, TLS %x", p.Proto, p.TLS.Version)
	for _, name := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"} {
		want(p.Header.Get(name) != "", "the page has no %s header", name)
	}
	_, err := handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err != nil, "the kiosk accepts TLS 1.2")
	for _, encoding := range []string{"zstd", "gzip"} {
		p = admin.get("/static/"+h.Version+"/kiosk.js", "Accept-Encoding", encoding)
		want(p.StatusCode == http.StatusOK && p.Header.Get("Content-Encoding") == encoding,
			"kiosk.js asked for as %s came as %q with %d", encoding, p.Header.Get("Content-Encoding"), p.StatusCode)
		want(strings.Contains(p.Header.Get("Cache-Control"), "immutable"), "kiosk.js is not served as immutable")
	}
	plain := &http.Client{
		Transport:     &http.Transport{DialContext: dialer(kiosk)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
	resp, err := plain.Get("http://" + kioskHost + "/admin/visits?q=x")
	must(err)
	resp.Body.Close()
	want(resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") == "https://"+kioskHost+"/admin/visits?q=x",
		"port 80 answers %d to %q", resp.StatusCode, resp.Header.Get("Location"))

	// A tablet that is not enrolled gets no data and no staff page.
	p = tablet.get("/api/visits/open")
	want(p.StatusCode == http.StatusUnauthorized, "an unenrolled tablet's list answers %d", p.StatusCode)
	p = tablet.get("/admin/visits")
	want(p.StatusCode == http.StatusSeeOther && !strings.Contains(p.body, "<table"), "the admin pages answer %d without a sign-in", p.StatusCode)

	// An Administrator can also sign in through the Entra ID stand-in.
	newBrowser(kiosk, true).signInWithMicrosoft()

	// The admin signs in, publishes the agreement, and creates an
	// enrollment code for the tablet.
	admin = newBrowser(kiosk, true)
	admin.signIn()
	p = admin.get("/admin/visits")
	want(strings.Contains(p.body, "Scheduled backups are disabled. Visit data is stored only on this server."), "a new installation does not say that backups are off")
	p = admin.post("/admin/nda", url.Values{"text": {ndaText}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "agreement"), "publishing the agreement answers %d: %s", p.StatusCode, p.body)
	p = admin.post("/admin/kiosks", url.Values{"site": {"LAB"}, "label": {"Front lobby"}})
	code := find(p.body, `<code class="big">([^<]+)</code>`, "the one-time code")[1]

	// The tablet enrolls, checks a guest in, checks the guest out, reopens
	// the visit with Undo, and checks the guest out again.
	p = tablet.post("/enroll", url.Values{"code": {code}})
	want(p.StatusCode == http.StatusSeeOther && p.Header.Get("Location") == "/", "enrolling answers %d to %q", p.StatusCode, p.Header.Get("Location"))
	p = tablet.get("/")
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "kiosk.js"), "the enrolled tablet gets no kiosk page: %d", p.StatusCode)
	h, ok := admin.ask()
	want(ok && h.NDA != 0, "the status route names no agreement: %+v", h)
	id := visitID()
	p = tablet.json(http.MethodPut, "/api/visits/"+id, map[string]any{
		"nda": h.NDA, "name": guest, "company": "Analytical Engines", "email": "ada@example.com",
		"host": "Charles Babbage", "purpose": "The lab's end-to-end run", "us_person": true,
	})
	want(p.StatusCode == http.StatusCreated, "the check-in answers %d: %s", p.StatusCode, p.body)
	p = tablet.get("/api/visits/open")
	want(strings.Contains(p.body, id) && strings.Contains(p.body, `"first":"Ada"`) && !strings.Contains(p.body, "Lovelace"),
		"the check-out list is not the visit's id, first name and initial: %s", p.body)
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout", "", nil)
	want(p.StatusCode/100 == 2, "the check-out answers %d: %s", p.StatusCode, p.body)
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout/undo", "", nil)
	want(p.StatusCode/100 == 2, "the undo answers %d: %s", p.StatusCode, p.body)
	p = tablet.get("/api/visits/open")
	want(strings.Contains(p.body, id), "the visit is not open again after Undo: %s", p.body)
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout", "", nil)
	want(p.StatusCode/100 == 2, "the second check-out answers %d: %s", p.StatusCode, p.body)

	// The record as the admin sees it, and its chain head.
	p = admin.get("/admin/visits?q=Lovelace")
	want(strings.Contains(p.body, guest) && strings.Contains(p.body, id), "the search does not find the visit:\n%s", p.body)
	p = admin.get("/admin/visits/" + id)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "what a guest sees here stays here"), "the visit's page does not show the agreement's text")
	p = admin.get("/admin/export.csv?q=Lovelace")
	want(strings.Contains(p.Header.Get("Content-Type"), "text/csv") && strings.Contains(p.body, guest), "the export does not hold the visit: %s", p.body)
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Verification succeeded."), "the record is not whole:\n%s", p.body)
	keep("visit", id)
	cookies := tablet.client.Jar.Cookies(&url.URL{Scheme: "https", Host: kioskHost, Path: "/"})
	want(len(cookies) == 1, "the tablet holds %d cookies", len(cookies))
	keep("tablet", cookies[0].Name+"="+cookies[0].Value)

	// A Host from the directory sees the visits of their own sites only, and
	// none of the Administrator pages.
	p = admin.get("/admin/users")
	hostUser := find(p.body, regexp.QuoteMeta(adHostIs)+`[\s\S]*?action="/admin/users/(\d+)"`, "the directory's Host among the users")[1]
	p = admin.post("/admin/users/"+hostUser, url.Values{"action": {"edit"}, "host": {"1"}, "site": {"ANNEX"}})
	want(p.StatusCode == http.StatusOK, "giving the Host a site answers %d: %s", p.StatusCode, p.body)
	host := newBrowser(kiosk, false)
	p = host.post("/admin/login", url.Values{"name": {adHost}, "password": {"not the password"}})
	want(p.StatusCode == http.StatusUnauthorized, "a wrong directory password answers %d", p.StatusCode)
	p = host.post("/admin/login", url.Values{"name": {"nora"}, "password": {state("directory-password")}})
	want(p.StatusCode == http.StatusUnauthorized, "someone in neither group signs in: %d", p.StatusCode)
	p = host.post("/admin/login", url.Values{"name": {adHost}, "password": {state("directory-password")}})
	want(p.StatusCode == http.StatusSeeOther, "the directory Host's sign-in answers %d: %s", p.StatusCode, p.body)
	p = host.get("/admin/visits?q=Lovelace")
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, guest), "a Host of another site finds the visit: %d", p.StatusCode)
	p = host.get("/admin/visits/" + id)
	want(p.StatusCode == http.StatusNotFound, "a Host of another site opens the visit's record: %d", p.StatusCode)
	p = host.get("/admin/export.csv?site=LAB")
	want(p.StatusCode == http.StatusBadRequest && !strings.Contains(p.body, guest), "a Host of another site exports this one: %d", p.StatusCode)
	for _, path := range []string{"/admin/nda", "/admin/kiosks", "/admin/verify", "/admin/backup", "/admin/users", "/admin/sources"} {
		p = host.get(path)
		want(p.StatusCode == http.StatusForbidden, "a Host gets %d from %s", p.StatusCode, path)
	}
	p = admin.post("/admin/users/"+hostUser, url.Values{"action": {"edit"}, "host": {"1"}, "site": {"LAB", "ANNEX"}})
	want(p.StatusCode == http.StatusOK, "giving the Host this site answers %d", p.StatusCode)
	p = host.get("/admin/visits?q=Lovelace")
	want(strings.Contains(p.body, guest), "a Host of this site does not find the visit:\n%s", p.body)
	p = host.get("/admin/export.csv?q=Lovelace")
	want(strings.Contains(p.body, guest), "a Host of this site cannot export the visit")

	// The Host registers an expected guest for today and answers the US
	// person question for them. The guest finds their name on the tablet,
	// which does not reveal the answer. The check-in sends no answer and
	// consumes the expected-guest entry.
	p = host.get("/admin/expected")
	day := find(p.body, `name="day" required min="(\d{4}-\d{2}-\d{2})"`, "today on the Expected page")[1]
	p = host.post("/admin/expected", url.Values{"site": {"LAB"}, "day": {day}, "name": {expectedGuest},
		"company": {"Apollo Software"}, "host": {adHostIs}, "purpose": {"A design review"}, "us_person": {"yes"}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Guest registered."), "expecting a guest answers %d: %s", p.StatusCode, p.body)
	p = tablet.get("/api/expected")
	entry := find(p.body, `\{"id":"([A-Z2-7]{26})","first":"Margaret","initial":"H"\}`, "the expected guest on the tablet")[1]
	want(!strings.Contains(p.body, "Hamilton") && !strings.Contains(p.body, "Apollo"), "the tablet's list of expected guests holds more than a first name and an initial: %s", p.body)
	p = tablet.get("/api/expected/" + entry)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `"name":"`+expectedGuest+`"`) && strings.Contains(p.body, `"host":"`+adHostIs+`"`) && strings.Contains(p.body, `"purpose":"A design review"`) &&
		strings.Contains(p.body, `"answered":true`) && !strings.Contains(p.body, "us_person"),
		"the expected guest's form answers %d: %s", p.StatusCode, p.body)
	second := visitID()
	p = tablet.json(http.MethodPut, "/api/visits/"+second, map[string]any{
		"nda": h.NDA, "name": expectedGuest, "company": "Apollo Software", "email": "",
		"host": adHostIs, "purpose": "A design review", "expected": entry,
	})
	want(p.StatusCode == http.StatusCreated, "the expected guest's check-in answers %d: %s", p.StatusCode, p.body)
	p = tablet.get("/api/expected")
	want(!strings.Contains(p.body, entry), "the guest who checked in is still expected: %s", p.body)
	p = host.get("/admin/expected")
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, expectedGuest), "the Host's list still expects the guest who checked in")

	// The guest leaves without checking out on the tablet, and the Host
	// closes the visit.
	p = host.post("/admin/visits/"+second+"/checkout", url.Values{})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Guest checked out."), "the Host's check-out answers %d: %s", p.StatusCode, p.body)
	p = host.get("/admin/visits/" + second)
	want(strings.Contains(p.body, "Closed by staff"), "the record does not say that staff closed the visit")
	p = tablet.get("/api/visits/open")
	want(!strings.Contains(p.body, second), "the visit staff closed is still on the tablet's list: %s", p.body)

	// The tablet suggests the members of its site's groups in both
	// directories (including a nested group) and the site's Host, and
	// nobody else from either directory.
	p = tablet.get("/")
	for _, name := range []string{"Alan Turing", "Katherine Johnson", entraOnly, adHostIs} {
		want(strings.Contains(p.body, `<option value="`+name+`">`), "the tablet does not suggest %s", name)
	}
	want(strings.Contains(p.body, `list="hosts"`) && strings.Count(p.body, `<option value="Alan Turing">`) == 1 &&
		!strings.Contains(p.body, "Ann Admin") && !strings.Contains(p.body, adGuestOf) && !strings.Contains(p.body, "Nora") && !strings.Contains(p.body, "Lab Admin"),
		"the tablet suggests someone twice, or someone who is neither of its site's groups nor its Host")

	// The chain head, after everything this scene wrote.
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Verification succeeded."), "the record is not whole:\n%s", p.body)
	seq, hash := head(p.body)
	keep("head", fmt.Sprintf("%d %s", seq, hash))

	// Choosing SSH with the schedule off makes the service generate its key
	// pair, and the page shows the public key to install on the target.
	form := backupForm("off", "01:00", "ssh")
	form.Set("ssh_host", target)
	form.Set("ssh_user", "backup")
	form.Set("ssh_folder", "backups")
	p = admin.post("/admin/backup", form)
	keep("backup.pub", find(p.body, `<code id="key">(ssh-ed25519 [^<]+)</code>`, "the public key")[1]+"\n")

	// Caddy replaces any X-Forwarded-For header a client sends, so sending a
	// different address each time does not bypass the enrollment rate limit
	// of five tries in ten minutes. This check comes last because it uses up
	// the limit.
	stranger := newBrowser(kiosk, false)
	for try := 1; try <= 6; try++ {
		p = stranger.post("/enroll", url.Values{"code": {"WRONGCODE"}}, "X-Forwarded-For", fmt.Sprintf("203.0.113.%d", try))
		where := p.Header.Get("Location")
		switch {
		case try == 1:
			want(where == "/?enroll=failed", "a wrong code answers %q", where)
		case try == 6:
			want(where == "/?enroll=wait", "the sixth try from one address under six names answers %q", where)
		}
	}
	say("a guest checked in and out, an expected guest checked in and was checked out by a Host, the tablet suggests its site's people, the record is whole at event %d, and the transport is as designed", seq)
}

// registration configures the kiosk's app registration on the Microsoft 365
// page, as an Administrator would: the tenant in a custom cloud with the
// stand-in's three endpoints, a certificate generated on the kiosk, and its
// upload. Until the upload, the tenant rejects the kiosk's token requests.
func registration(admin *browser) {
	p := admin.post("/admin/m365", url.Values{
		"cloud": {"other"}, "tenant": {entraTenant}, "client": {entraClient}, "login": {entraAddress}, "graph": {entraAddress + "/graph"}, "teams": {entraAddress + "/teams"},
	})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Settings saved.</p>`) && strings.Contains(p.body, "No certificate has been generated"),
		"saving the registration answers %d: %s", p.StatusCode, p.body)
	// Entra ID sign-in cannot be turned on before a certificate exists.
	p = admin.post("/admin/sources", url.Values{"oidc_on": {"on"}, "oidc_admins": {entraAdmins}})
	want(p.StatusCode == http.StatusBadRequest && strings.Contains(p.body, "Entra ID: The app registration is not configured. Configure it on the Microsoft 365 page."),
		"Entra ID without a certificate answers %d: %s", p.StatusCode, p.body)

	p = admin.post("/admin/m365/certificate", nil)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Certificate generated."), "making the certificate answers %d: %s", p.StatusCode, p.body)
	p = admin.post("/admin/m365/check", nil)
	want(p.StatusCode == http.StatusBadGateway && strings.Contains(p.body, "the certificate is not registered for this application"),
		"a certificate the tenant was not given answers %d: %s", p.StatusCode, p.body)

	// The upload: the page's download is the certificate without a key.
	p = admin.get("/admin/m365/certificate.cer")
	want(p.StatusCode == http.StatusOK && strings.HasPrefix(p.body, "-----BEGIN CERTIFICATE-----") && !strings.Contains(p.body, "KEY"),
		"the certificate's download answers %d: %s", p.StatusCode, p.body)
	keep(entraCertificate, p.body)
	p = admin.post("/admin/m365/check", nil)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Connection succeeded. The certificate was accepted.") &&
		strings.Contains(p.body, "<td>Granted, not in use</td>") && !strings.Contains(p.body, "<td>Granted</td>") && !strings.Contains(p.body, `class="tag off"`),
		"the uploaded certificate answers %d: %s", p.StatusCode, p.body)
	say("the kiosk made its certificate, and the tenant takes it once it is uploaded")
}

// sourcesForm returns the Sign-in page's form with both of the lab's
// directories turned on.
func sourcesForm() url.Values {
	return url.Values{
		"oidc_on": {"on"}, "oidc_admins": {entraAdmins}, "oidc_hosts": {entraHosts}, "oidc_suggest_LAB": {entraSite},
		"ldap_on": {"on"}, "ldap_host": {adServer}, "ldap_security": {"ldaps"}, "ldap_ca": {readFile(filepath.Join(lab, "pki", "ca.pem"))},
		"ldap_bind": {adReader}, "ldap_password": {state("reader-password")}, "ldap_base": {adBase},
		"ldap_admins": {adAdmins}, "ldap_hosts": {adHosts}, "ldap_suggest_LAB": {adSite},
	}
}

// sources turns on both sign-in sources on their page, as an Administrator
// would, and signs in through each.
func sources(admin *browser, kiosk string) {
	admin.signIn()
	p := newBrowser(kiosk, false).get("/admin/login")
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, "Microsoft"), "a new installation offers a sign-in through Microsoft")
	registration(admin)
	form := sourcesForm()

	// A directory that cannot be reached is still saved, the page reports
	// the error, and local sign-in keeps working.
	wrong := sourcesForm()
	wrong.Set("ldap_password", "not the reader's password")
	p = admin.post("/admin/sources", wrong)
	want(p.StatusCode == http.StatusBadGateway && strings.Contains(p.body, `<p class="problem" role="alert">Settings saved. `) && strings.Contains(p.body, "Active Directory sign-in is unavailable"),
		"a wrong reading password answers %d: %s", p.StatusCode, p.body)
	admin.until(time.Minute, "with the directory's alert", func(h health) bool { return slices.Contains(h.Alerts, "directory_failed") })
	newBrowser(kiosk, true).signInAnew()

	// Both directories are read. The site's people are the members of its
	// two groups, and a person in both counts once.
	p = admin.post("/admin/sources", form)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Settings saved. Connected to Entra ID. Found in the groups: Administrators 1, Hosts 1. "+
		"Connected to Active Directory. Found under the Base DN: Administrators 1, Hosts 2. Suggestion group members: LAB 3."),
		"saving the sources answers %d: %s", p.StatusCode, p.body)
	want(!strings.Contains(p.body, state("reader-password")), "the page shows a secret")
	admin.until(time.Minute, "without the directory's alert", func(h health) bool { return !slices.Contains(h.Alerts, "directory_failed") })

	// The registration has exactly the permissions the sign-in needs, and a
	// person in both directories is one account.
	p = admin.get("/admin/m365")
	want(strings.Count(p.body, "<td>Granted</td>") == 2 && !strings.Contains(p.body, `class="tag off"`),
		"the registration's permissions:\n%s", p.body)
	p = admin.get("/admin/users")
	want(strings.Count(p.body, "<strong>"+adHostIs+"</strong>") == 1 && strings.Contains(p.body, "<span>Active Directory, Entra ID</span>"),
		"a Host of both directories is not one account:\n%s", p.body)

	// An Administrator from the directory, through a nested group.
	directoryAdmin := newBrowser(kiosk, true)
	p = directoryAdmin.post("/admin/login", url.Values{"name": {adAdmin}, "password": {state("directory-password")}})
	want(p.StatusCode == http.StatusOK && p.Request.URL.Path == "/admin/" && strings.Contains(p.body, `href="/admin/users"`),
		"the directory Administrator's sign-in ended at %s with %d: %s", p.Request.URL, p.StatusCode, p.body)
	say("Entra ID and the directory are on, and an Administrator signed in through the directory over LDAPS")
}

// notices tests who is notified of what, through both email channels.
// Through the SMTP server: a test message, the person a Host selected when
// registering an expected guest (at registration and again at check-in),
// and the front desk for a guest who names nobody the site knows. Through
// Microsoft 365: a test message, the person a walk-in names, and the alerts
// address when an alert is raised and when it is cleared. In Teams, in
// addition to email: a test notification, the person a walk-in names, and a
// person the app is not installed for, who is counted and still notified by
// email. The scene turns email and Teams off at the end and saves the new
// chain head, because it wrote to the record.
func notices(admin *browser, kiosk string) {
	admin.signIn()
	sent := func(what string, form url.Values, said string) {
		p := admin.post("/admin/notifications"+what, form)
		want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">`+said), "%s on the Notifications page answers %d: %s", said, p.StatusCode, p.body)
	}
	tablet := newBrowser(kiosk, false)
	name, value, _ := strings.Cut(state("tablet"), "=")
	tablet.client.Jar.SetCookies(&url.URL{Scheme: "https", Host: kioskHost, Path: "/"},
		[]*http.Cookie{{Name: name, Value: value, Path: "/", Secure: true}})
	h, ok := admin.ask()
	want(ok && h.NDA != 0, "the status route names no agreement: %+v", h)
	arrive := func(guest, visiting, entry string) {
		form := map[string]any{"nda": h.NDA, "name": guest, "company": "Flight Research", "email": "", "host": visiting, "purpose": "A review"}
		if entry == "" {
			form["us_person"] = true
		} else {
			form["expected"] = entry
		}
		p := tablet.json(http.MethodPut, "/api/visits/"+visitID(), form)
		want(p.StatusCode == http.StatusCreated, "the check-in of %s answers %d: %s", guest, p.StatusCode, p.body)
	}

	// Through the SMTP server, with its CA certificate entered on the page.
	sent("", url.Values{"way": {"smtp"}, "from": {mailFrom}, "smtp_host": {mailHost}, "smtp_security": {"starttls"},
		"smtp_ca": {state("mail-ca.pem")}, "alerts": {mailAlerts}}, "Settings saved. Send a test email to verify delivery.")
	sent("/test", url.Values{"to": {entraAdmin}}, "Test email sent to "+entraAdmin+".")
	m := told(smtpSink, entraAdmin, "Test email from")
	want(strings.Contains(m.Text, "Email delivery is working"), "the test message reads:\n%s", m.Text)
	p := admin.post("/admin/sites", url.Values{"code": {"LAB"}, "name": {"The Lab"}, "zone": {zone}, "desk": {mailDesk}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Site LAB saved."), "giving the site a front desk answers %d: %s", p.StatusCode, p.body)

	// The Host registers an expected guest for one of the site's people, who
	// is notified at once and again when the guest checks in.
	host := newBrowser(kiosk, false)
	p = host.post("/admin/login", url.Values{"name": {adHost}, "password": {state("directory-password")}})
	want(p.StatusCode == http.StatusSeeOther, "the directory Host's sign-in answers %d: %s", p.StatusCode, p.body)
	p = host.get("/admin/expected")
	day := find(p.body, `name="day" required min="(\d{4}-\d{2}-\d{2})"`, "today on the Expected page")[1]
	p = host.post("/admin/expected", url.Values{"site": {"LAB"}, "day": {day}, "name": {"Annie Easley"},
		"company": {"Flight Research"}, "host": {entraOnly}, "purpose": {"A review"}, "us_person": {"yes"}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Guest registered. "+entraOnly+" is notified by email now, and again when the guest checks in."),
		"expecting a guest for one of the site's people answers %d: %s", p.StatusCode, p.body)
	m = told(smtpSink, "dorothy@lab.test", "Annie Easley is scheduled to visit you")
	want(strings.Contains(m.Text, "Registered by: "+adHostIs) && strings.Contains(m.Text, "Site: The Lab"), "the message of a scheduled guest reads:\n%s", m.Text)
	p = tablet.get("/api/expected")
	entry := find(p.body, `\{"id":"([A-Z2-7]{26})","first":"Annie","initial":"E"\}`, "the expected guest on the tablet")[1]
	arrive("Annie Easley", entraOnly, entry)
	m = told(smtpSink, "dorothy@lab.test", "Annie Easley has arrived")
	want(strings.Contains(m.Text, "Registered by: "+adHostIs) && strings.Contains(m.Text, "Company: Flight Research"), "the message of the arrival reads:\n%s", m.Text)

	// The arrival of a guest who names nobody the site knows goes to the
	// site's front desk.
	arrive("Mary Jackson", "Charles Babbage", "")
	m = told(smtpSink, mailDesk, "Mary Jackson has arrived for Charles Babbage")
	want(strings.Contains(m.Text, "Host: Charles Babbage"), "the message to the front desk reads:\n%s", m.Text)

	// Through Microsoft 365, as the one mailbox Exchange Online allows the
	// registration to send as. A walk-in names one of the site's people, who
	// is in both directories as one person.
	sent("", url.Values{"way": {"graph"}, "from": {mailFrom}, "alerts": {mailAlerts}}, "Settings saved. Send a test email to verify delivery.")
	sent("/test", url.Values{"to": {entraAdmin}}, "Test email sent to "+entraAdmin+".")
	told(graphSink, entraAdmin, "Test email from")
	arrive("Christine Darden", "Alan Turing", "")
	m = told(graphSink, "alan@lab.test", "Christine Darden has arrived")
	want(strings.Contains(m.Text, "You received this notification because the guest entered your name"), "the message to the person a walk-in named reads:\n%s", m.Text)

	// A raised alert is emailed to the alerts address within the next
	// minute, and so is its clearing.
	wrong := sourcesForm()
	wrong.Set("ldap_password", "not the reader's password")
	p = admin.post("/admin/sources", wrong)
	want(p.StatusCode == http.StatusBadGateway, "a wrong reading password answers %d: %s", p.StatusCode, p.body)
	admin.until(time.Minute, "with the directory's alert", func(h health) bool { return slices.Contains(h.Alerts, "directory_failed") })
	m = told(graphSink, mailAlerts, "alert raised")
	want(strings.Contains(m.Text, "Raised: The last synchronization of"), "the message of an alert reads:\n%s", m.Text)
	p = admin.post("/admin/sources", sourcesForm())
	want(p.StatusCode == http.StatusOK, "saving the sources again answers %d: %s", p.StatusCode, p.body)
	admin.until(time.Minute, "without the directory's alert", func(h health) bool { return !slices.Contains(h.Alerts, "directory_failed") })
	m = told(graphSink, mailAlerts, "alert cleared")
	want(strings.Contains(m.Text, "Cleared: The last synchronization of"), "the message of a cleared alert reads:\n%s", m.Text)

	// In Teams, in addition to email. The kiosk provides the Teams app
	// package for its registration. The test notification goes to the user
	// who requests it: here, an Administrator signed in through Microsoft.
	p = admin.get("/admin/m365/teams.zip")
	want(p.StatusCode == http.StatusOK && strings.HasPrefix(p.body, "PK"), "the Teams app answers %d", p.StatusCode)
	sent("", url.Values{"way": {"graph"}, "from": {mailFrom}, "alerts": {mailAlerts}, "teams": {"on"}}, "Settings saved. Send a test email to verify delivery.")
	p = admin.post("/admin/notifications/teams", url.Values{})
	want(p.StatusCode == http.StatusBadRequest && strings.Contains(p.body, "This account has no Entra ID or Active Directory identity"), "a local account's test notification answers %d: %s", p.StatusCode, p.body)
	entra := newBrowser(kiosk, true)
	entra.signInWithMicrosoft()
	p = entra.post("/admin/notifications/teams", url.Values{})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Test notification sent.`), "the test notification answers %d: %s", p.StatusCode, p.body)
	noted(entraAdmin, "testNotification", "")

	// A walk-in names one of the site's people, who is notified both ways.
	// The app is not installed for the next person named: the email reaches
	// her, Teams rejects her, and the rejection is counted without raising
	// an alert.
	arrive("Katherine Johnson", "Alan Turing", "")
	a := noted("alan@lab.test", "guestArrived", "Katherine Johnson")
	want(a.Topic == "The Lab" && strings.Contains(a.Preview, "Katherine Johnson from Flight Research checked in at The Lab"), "the notification of an arrival reads: %+v", a)
	told(graphSink, "alan@lab.test", "Katherine Johnson has arrived")
	arrive("Gladys West", entraOnly, "")
	told(graphSink, "dorothy@lab.test", "Gladys West has arrived")
	eventually(time.Minute, func() bool {
		p = admin.get("/admin/notifications")
		return strings.Contains(p.body, "Rejected by Teams in the last seven days: 1 user.")
	}, func() string { return "the Notifications page does not count the person Teams refused:\n" + p.body })
	h, ok = admin.ask()
	want(ok && len(h.Alerts) == 0, "a person Teams refused raised an alert: %+v", h)

	// Turn email and Teams off again for the scenes that follow, and check
	// that no alert is active.
	sent("", url.Values{"alerts": {mailAlerts}}, "Settings saved.</p>")
	admin.until(time.Minute, "without alerts", func(h health) bool { return len(h.Alerts) == 0 })
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Verification succeeded."), "the record is not whole:\n%s", p.body)
	seq, hash := head(p.body)
	keep("head", fmt.Sprintf("%d %s", seq, hash))
	say("a person was told of a scheduled guest and of the arrival, a front desk of a guest for nobody it knows, and the alerts address of an alert, by SMTP and through Microsoft 365, and a person was told in Teams")
}

// restore uploads the snapshot from the backup target to a newly built
// kiosk, and checks that the first kiosk's record is in it.
func restore(admin *browser, kiosk, file string) {
	h := admin.until(time.Minute, "healthy", func(h health) bool { return h.Status != "" })
	want(h.NDA == 0, "the new kiosk already has an agreement: %+v", h)
	admin.signIn()

	upload := func(confirm string) page {
		return admin.upload("/admin/backup/restore", "confirm", confirm, "file", file)
	}
	p := upload("not-the-name")
	want(p.StatusCode != http.StatusAccepted, "a restore with the wrong name typed was accepted")
	p = upload(kioskHost)
	want(p.StatusCode == http.StatusAccepted, "the restore answers %d: %s", p.StatusCode, p.body)

	// The service exits, the supervisor restarts it, and on that start the
	// service moves the uploaded database into place.
	admin.until(time.Minute, "with the restored agreement", func(h health) bool { return h.NDA != 0 })
	p = admin.stay().get("/admin/visits")
	want(p.StatusCode == http.StatusSeeOther, "the session of before the restore still opens the admin pages: %d", p.StatusCode)
	admin = newBrowser(kiosk, true)
	admin.signIn()

	var seq int64
	var hash string
	_, err := fmt.Sscanf(state("head"), "%d %s", &seq, &hash)
	must(err)
	p = admin.post("/admin/verify", url.Values{"seq": {strconv.FormatInt(seq, 10)}, "hash": {hash}})
	want(strings.Contains(p.body, "Verification succeeded.") && strings.Contains(p.body, "The recorded chain head is present."),
		"the restored record does not verify against the head recorded on the first kiosk:\n%s", p.body)
	now, _ := head(p.body)
	want(now == seq+1, "the restored chain ends at event %d, not at the restore event %d", now, seq+1)
	p = admin.get("/admin/visits/" + state("visit"))
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, guest), "the restored record does not hold the visit")

	// The first kiosk's tablet is enrolled here too: its enrollment is in
	// the record, and the tablet stores nothing but the cookie.
	tablet := newBrowser(kiosk, false)
	name, value, _ := strings.Cut(state("tablet"), "=")
	tablet.client.Jar.SetCookies(&url.URL{Scheme: "https", Host: kioskHost, Path: "/"},
		[]*http.Cookie{{Name: name, Value: value, Path: "/", Secure: true}})
	p = tablet.get("/api/visits/open")
	want(p.StatusCode == http.StatusOK, "the first kiosk's tablet is not enrolled at the rebuilt one: %d", p.StatusCode)
	say("the rebuilt kiosk serves the first one's record, whole, with the restore as event %d", now)
}

// handshake connects to the kiosk with a server name, as a client that
// supports no TLS version newer than max (zero means the newest), and
// returns the negotiated connection state.
func handshake(kiosk, name string, max uint16) (tls.ConnectionState, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", net.JoinHostPort(kiosk, "443"),
		&tls.Config{RootCAs: trust(), ServerName: name, MaxVersion: max})
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

// answers reports whether the kiosk responds to a request for the given
// host name or address. It does not verify the certificate, because the
// test is about the name only.
func answers(kiosk, host string) bool {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: host},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(kiosk, "443"))
		},
	}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + host + "/healthz")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

// applied waits until the root job on the kiosk has processed the change a
// page just requested, and checks that the change was applied. The web
// server restarts in the meantime, so a request that fails is retried.
func (b *browser) applied(path string) {
	// The root job runs every minute, so the result arrives within seconds.
	eventually(30*time.Second, func() bool {
		p, err := b.try(http.MethodGet, path, "", nil)
		if err != nil || p.StatusCode != http.StatusOK || strings.Contains(p.body, `id="answer"`) || strings.Contains(p.body, "Status is not available yet") {
			return false
		}
		// The layout always contains the notice element, even when it is
		// empty, so remove the empty one before checking for a problem.
		said := strings.ReplaceAll(p.body, `<p class="problem" role="alert"></p>`, "")
		want(!strings.Contains(said, `class="problem"`), "root's run did not take the change of %s:\n%s", path, p.body)
		return true
	}, func() string { return "root's run on the kiosk did not answer the change of " + path })
}

// webServer plays an Administrator on the Web server and TLS Certificate
// pages, and a client that checks how the web server then behaves.
func webServer(admin *browser, kiosk string) {
	admin.signIn()

	// As provisioned: TLS 1.3 only, the post-quantum hybrid key exchange,
	// and any host name accepted.
	_, err := handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err != nil, "a new installation takes TLS 1.2")
	agreed, err := handshake(kiosk, kioskHost, 0)
	must(err)
	want(agreed.Version == tls.VersionTLS13 && agreed.CurveID == tls.X25519MLKEM768,
		"a new installation agreed TLS %x with the group %v, not TLS 1.3 with X25519MLKEM768", agreed.Version, agreed.CurveID)
	want(answers(kiosk, kiosk), "a new installation does not answer under its address")
	p := admin.get("/admin/web")
	want(strings.Contains(p.body, `name="tls" value="1.3" checked`) && strings.Contains(p.body, "Current: <code>"+kioskHost+"</code>"),
		"the Web server page does not show the defaults:\n%s", p.body)

	// The page rejects a name list that would lock out the current browser.
	// Then TLS 1.2 is turned on and the names are restricted to this one.
	form := url.Values{"tls": {"1.2"}, "group": {"x25519mlkem768", "x25519", "secp256r1"}, "compress": {"zstd", "gzip"},
		"suite": {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
		"names": {"elsewhere.lab.test"}, "restrict": {"on"}}
	p = admin.post("/admin/web", form)
	want(p.StatusCode == http.StatusBadRequest && strings.Contains(p.body, "This page was opened as "+kioskHost),
		"names without this browser's own were taken: %d", p.StatusCode)
	form.Set("names", kioskHost)
	p = admin.post("/admin/web", form)
	want(p.StatusCode == http.StatusOK, "saving the web server's choices answers %d: %s", p.StatusCode, p.body)
	admin.applied("/admin/web")
	agreed, err = handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err == nil && agreed.Version == tls.VersionTLS12, "TLS 1.2 was turned on and is not taken: %v", err)
	want(answers(kiosk, kioskHost), "the kiosk does not answer under its name any more")
	want(!answers(kiosk, kiosk), "the kiosk still answers under its address, with the names restricted")
	say("the web server took TLS 1.2 and one name from the page, and drops a request for any other")

	// A certificate as a password-protected PFX file, as OpenSSL writes it.
	upload := func(file, password string) page {
		return admin.upload("/admin/certificate", "file", file, "password", password)
	}
	served := func() *x509.Certificate {
		agreed, err := handshake(kiosk, kioskHost, 0)
		must(err)
		return agreed.PeerCertificates[0]
	}
	long := served()
	p = upload(filepath.Join(lab, "state", "short.pfx"), "")
	want(p.StatusCode == http.StatusUnprocessableEntity && strings.Contains(p.body, "password-protected"), "a PFX without its password answers %d", p.StatusCode)
	p = upload(filepath.Join(lab, "state", "short.pfx"), state("pfx-password"))
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, "PRIVATE KEY"), "the PFX answers %d: %s", p.StatusCode, p.body)
	admin.applied("/admin/certificate")
	short := served()
	want(!short.Equal(long) && time.Until(short.NotAfter) < 11*24*time.Hour, "the web server does not serve the uploaded certificate: it ends %s", short.NotAfter)
	p = admin.get("/admin/certificate")
	want(strings.Contains(p.body, "<code>"+kioskHost+"</code>") && strings.Contains(p.body, "visitor-kiosk lab authority"), "the TLS Certificate page does not show what is served:\n%s", p.body)

	// And one as PEM with the bag attributes OpenSSL writes before each part.
	p = upload(filepath.Join(lab, "state", "long.pem"), "")
	want(p.StatusCode == http.StatusOK, "the PEM file answers %d: %s", p.StatusCode, p.body)
	admin.applied("/admin/certificate")
	want(served().Equal(long), "the web server does not serve the certificate of the PEM file")
	say("the web server took a certificate as a PFX with a password, and one as PEM with bag attributes")
}

// updates plays an Administrator on the Updates page, on a kiosk whose
// update schedule is off: an update check, and a manual update run, which
// installs the named release. The page tracks both and shows the output of
// each.
func updates(admin *browser, version string) {
	admin.signIn()
	// An update check names the available release and builds nothing.
	p := admin.post("/admin/updates/check", url.Values{})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "In progress"), "asking for a look answers %d: %s", p.StatusCode, p.body)
	// shows polls the page until wanted returns true.
	shows := func(patience time.Duration, failure string, wanted func() bool) {
		eventually(patience, func() bool { p = admin.get("/admin/updates"); return wanted() },
			func() string { return failure + ":\n" + p.body })
	}
	shows(20*time.Second, "the look did not start within seconds", func() bool {
		return strings.Contains(p.body, "Checking for package upgrades")
	})
	shows(2*time.Minute, "the Updates page does not show what the look found", func() bool {
		return strings.Contains(p.body, "Update available: "+version+".") && !strings.Contains(p.body, "In progress")
	})
	p = admin.post("/admin/updates/run", url.Values{})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "In progress"), "asking for an update answers %d: %s", p.StatusCode, p.body)
	// The root job starts the update within seconds, not at the next minute,
	// and the page shows the run's output while it works.
	shows(20*time.Second, "the update run did not start within seconds", func() bool {
		return strings.Contains(p.body, "Upgrading system packages")
	})
	h := admin.until(10*time.Minute, "as "+version, func(h health) bool { return strings.HasPrefix(h.Version, version+"-") })
	// The run writes its notes after the new release responds.
	shows(2*time.Minute, "the Updates page does not show the run's outcome", func() bool {
		return strings.Contains(p.body, "<code>"+h.Version+"</code>") && strings.Contains(p.body, " is running.</li>")
	})
	// The console shows only one run: the output of the earlier update
	// check is gone.
	want(!strings.Contains(p.body, "Update available: "), "the console still shows what the look before the run wrote:\n%s", p.body)
	say("the Updates page started a run that brought %s", h.Version)
}
