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
		fail("usage: driver idp | driver directory | driver mail | driver repository | driver syslog | driver play SCENE KIOSK [ARGUMENT ...]")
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
		// Pat's administrative account is not synchronized from Active
		// Directory. Its name here is the address of the account there.
		entraAdmins: {oidctest.Person(entraAdmin, "Lab Admin"), oidctest.Person(adApart+"@lab.test", adApartIs)},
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
	adApart   = "pat_admin"
	adApartIs = "Pat Admin"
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
	// An administrative account that the organization keeps separately in
	// each directory: its user principal name is in the forest's own domain,
	// and its address is the name of the account in Entra ID.
	apart := person(adApart, adApartIs, adStaff)
	apart.Attributes["userprincipalname"] = []string{adApart + "@corp.lab.test"}
	ldaptest.Serve(listener,
		ldaptest.User(adReader, "svc-visitor", "The reader", state("reader-password")),
		ldaptest.Group(adAdmins), ldaptest.Group(adHosts), ldaptest.Group(adStaff, adAdmins), ldaptest.Group(adDesk, adHosts),
		// The people the tablet at LAB suggests: a group and a nested group.
		ldaptest.Group(adSite), ldaptest.Group(adCrew, adSite),
		person("alan", "Alan Turing", adSite),
		person("katherine", "Katherine Johnson", adCrew),
		person(adAdmin, "Ann Admin", adStaff),
		person(adHost, adHostIs, adDesk),
		apart,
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
	}, func() string {
		about := ""
		if guest != "" {
			about = " about the guest " + guest
		}
		return fmt.Sprintf("no Teams notification of type %s for %s%s arrived within 2 minutes", kind, person, about)
	})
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
	}, func() string {
		return fmt.Sprintf("no message to %s with a subject containing %q was recorded in the state file %s within 2 minutes", to, subject, sink)
	})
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
		want(len(server.Bad()) == 0, "the syslog collector rejected messages from the kiosk, reasons: %v", server.Bad())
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
	}, func() string {
		return fmt.Sprintf("no log line containing %s reached the syslog collector within 2 minutes", words)
	})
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
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Successfully saved the settings. Forwarding starts with the next log line.`),
		"turning on log forwarding on the Auditing page: status %d, want 200 with \"Successfully saved the settings. Forwarding starts with the next log line.\"; body: %s", p.StatusCode, p.body)
	line := logged(`"auditing":"save"`)
	want(line.Host == kioskHost && line.App == "belvedere" && line.Secure && line.Priority == 134 && strings.HasPrefix(line.Text, `{"time":"`),
		"the forwarded log line for the Auditing save is %+v, want the kiosk's host name, app belvedere, TLS, priority 134 and a text that starts with {\"time\":\"", line)
	eventually(time.Minute, func() bool {
		p = admin.get("/admin/auditing")
		return strings.Contains(p.body, "Status: Connected.")
	}, func() string {
		return "the Auditing page did not show \"Status: Connected.\" within 1 minute:\n" + p.body
	})
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Successfully verified "), "verifying the record: the page does not report a successful verification:\n%s", p.body)
	logged("/admin/verify")

	p = admin.post("/admin/auditing", url.Values{"syslog_host": {syslogHost}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Successfully saved the settings.</p>`), "turning off log forwarding on the Auditing page: status %d, want 200 with \"Successfully saved the settings.\"; body: %s", p.StatusCode, p.body)
	h, ok := admin.ask()
	want(ok && len(h.Alerts) == 0, "status route after log forwarding was turned off: %+v, want a response with no alerts", h)
	say("the kiosk forwarded its log to a syslog collector over TLS, one message per log line, with the kiosk's host name")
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
	}, func() string { return "timed out after 2 minutes waiting for a write to the SharePoint list: " + what })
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
	want(ok && h.NDA != 0, "the status route reports no published agreement: %+v, want a response with nda not 0", h)

	site := "https://" + listHost + listPath
	p := admin.post("/admin/auditing", url.Values{"sharepoint": {"on"}, "sharepoint_site": {site}, "sharepoint_list": {"Guest Book"}})
	want(p.StatusCode == http.StatusBadRequest && strings.Contains(p.body, `role="alert">SharePoint: Site or list not found.`),
		"turning on the SharePoint visitor log with a list that does not exist: status %d, want 400 with \"SharePoint: Site or list not found.\"; body: %s", p.StatusCode, p.body)
	p = admin.post("/admin/auditing", url.Values{"sharepoint": {"on"}, "sharepoint_site": {site}, "sharepoint_list": {listName}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Successfully saved the settings.`+"\n"+`Successfully verified the list.`),
		"turning on the SharePoint visitor log on the Auditing page: status %d, want 200 with \"Successfully verified the list.\"; body: %s", p.StatusCode, p.body)
	p = admin.get("/admin/m365")
	want(strings.Count(p.body, "<td>Granted</td>") == 3 && !strings.Contains(p.body, `class="tag off"`),
		"the Microsoft 365 page with the visitor log on: want exactly 3 permissions shown as \"Granted\" and no element with class \"tag off\":\n%s", p.body)

	id := visitID()
	p = tablet.json(http.MethodPut, "/api/visits/"+id, map[string]any{
		"nda": h.NDA, "name": "Mae Jemison", "company": "Flight Research", "email": "mae@example.com",
		"host": "Alan Turing", "purpose": "A review", "us_person": true,
	})
	want(p.StatusCode == http.StatusCreated, "check-in from the tablet: status %d, want 201; body: %s", p.StatusCode, p.body)
	made := written("the new item for the visit", func(w oidctest.Written) bool { return w.Made && w.Fields["Title"] == id })
	for column, value := range map[string]any{
		"VisitSite": "LAB", "VisitorName": "Mae Jemison", "VisitorCompany": "Flight Research", "VisitorEmail": "mae@example.com", "VisitHost": "Alan Turing",
		"VisitPurpose": "A review", "USPerson": true, "NDAVersion": float64(h.NDA), "VisitState": "open", "DetailsPurged": false,
	} {
		want(made.Fields[column] == value, "the new SharePoint list item: column %s is %v, which is not the expected value; the write: %+v", column, made.Fields[column], made)
	}
	_, ended := made.Fields["VisitEnded"]
	want(made.List == listName && !ended && made.Fields["CheckedIn"] != nil && made.Fields["KioskID"] != nil, "the write that created the SharePoint list item is %+v, want the list \"Visitor Log\", CheckedIn and KioskID set, and no VisitEnded", made)

	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout", "", nil)
	want(p.StatusCode/100 == 2, "check-out from the tablet: status %d, want 2xx; body: %s", p.StatusCode, p.body)
	closed := written("the update of the visit's item at check-out", func(w oidctest.Written) bool {
		return !w.Made && w.Item == made.Item && w.Fields["VisitState"] == "checked out"
	})
	want(len(closed.Fields) == 3 && closed.Fields["VisitEnded"] != nil && closed.Fields["DetailsPurged"] == false, "the update of the SharePoint list item at check-out is %+v, want exactly 3 fields: VisitState, VisitEnded set and DetailsPurged false", closed)
	p = admin.get("/admin/auditing")
	want(strings.Contains(p.body, "Status: No errors."), "the Auditing page does not show \"Status: No errors.\" after the visit was written to SharePoint:\n%s", p.body)
	p = admin.post("/admin/auditing/list", nil)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Successfully verified the list.`), "verifying the SharePoint list from the Auditing page: status %d, want 200 with \"Successfully verified the list.\"; body: %s", p.StatusCode, p.body)

	p = admin.post("/admin/auditing", url.Values{"sharepoint_site": {site}, "sharepoint_list": {listName}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Successfully saved the settings.</p>`), "turning off the SharePoint visitor log on the Auditing page: status %d, want 200 with \"Successfully saved the settings.\"; body: %s", p.StatusCode, p.body)
	h, ok = admin.ask()
	want(ok && len(h.Alerts) == 0, "status route after the SharePoint visitor log was turned off: %+v, want a response with no alerts", h)
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Successfully verified "), "verifying the record: the page does not report a successful verification:\n%s", p.body)
	seq, hash := head(p.body)
	keep("head", fmt.Sprintf("%d %s", seq, hash))
	say("a check-in created an item in the SharePoint list, and the check-out updated that item")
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
	want(pool.AppendCertsFromPEM([]byte(readFile(filepath.Join(lab, "pki", "ca.pem")))), "the lab's CA file pki/ca.pem contains no PEM certificate")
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
		return fmt.Sprintf("timed out after %s waiting for the status route to report %s; its last response: %+v", patience, what, last)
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
	want(p.StatusCode == http.StatusSeeOther || p.StatusCode == http.StatusUnauthorized, "sign-in as the first account with the lab's admin password: status %d, want 303 or 401; body: %s", p.StatusCode, p.body)
	if p.StatusCode == http.StatusUnauthorized {
		p = b.stay().post("/admin/login", form(defaultPassword))
		want(p.StatusCode == http.StatusSeeOther, "sign-in as the first account with the default password: status %d, want 303; body: %s", p.StatusCode, p.body)
		for _, path := range []string{"/admin/visits", "/admin/backup", "/admin/users"} {
			p = b.stay().get(path)
			want(p.StatusCode == http.StatusSeeOther && p.Header.Get("Location") == "/admin/account",
				"GET %s while the account still has the default password: status %d, Location %q, want 303 to /admin/account", path, p.StatusCode, p.Header.Get("Location"))
		}
		p = b.post("/admin/account", url.Values{"action": {"password"}, "current": {defaultPassword}, "new": {labs}, "again": {labs}})
		want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Successfully changed the password"), "changing the default password on the account page: status %d, want 200 with \"Successfully changed the password\"; body: %s", p.StatusCode, p.body)
		say("the first account signed in with the default password and was required to set a new one")
	}
	p = b.get("/admin/visits")
	want(p.StatusCode == http.StatusOK && p.Request.URL.Path == "/admin/visits", "GET /admin/visits after the sign-in ended at %s with status %d, want /admin/visits with 200; body: %s", p.Request.URL, p.StatusCode, p.body)
}

// signInWithMicrosoft signs a browser in through the identity provider and
// checks that it lands back on the kiosk.
func (b *browser) signInWithMicrosoft() {
	p := b.get("/admin/login/oidc")
	want(p.StatusCode == http.StatusOK && p.Request.URL.Path == "/admin/" && p.Request.URL.Host == kioskHost,
		"sign-in through Microsoft ended at %s with status %d, want /admin/ on the kiosk with 200; body: %s", p.Request.URL, p.StatusCode, p.body)
}

// find returns the submatches of a pattern in a page, HTML-unescaped as a
// browser would show them (for example an escaped + or quote).
func find(body, pattern, what string) []string {
	m := regexp.MustCompile(pattern).FindStringSubmatch(body)
	want(m != nil, "the response body does not contain %s:\n%s", what, body)
	for i := range m {
		m[i] = html.UnescapeString(m[i])
	}
	return m
}

// userRows returns the rows of the Users page's table that show a name.
func userRows(body, name string) []string {
	var rows []string
	for _, row := range strings.Split(body, "<tr>") {
		if strings.Contains(row, "<strong>"+name+"</strong>") {
			rows = append(rows, row)
		}
	}
	return rows
}

// head reads the chain head from the Verify page.
func head(body string) (seq int64, hash string) {
	m := find(body, `<dt>Sequence number</dt><dd><code>(\d+)</code></dd>\s*<dt>Hash</dt><dd><code id="head">([0-9a-f]{64})</code>`, "the chain head (sequence number and hash)")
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
		want(p.StatusCode == http.StatusOK, "GET /admin/backup: status %d, want 200", p.StatusCode)
		if strings.Contains(p.body, "<dd>Failed: ") {
			fail("the backup page shows a failed backup: %s", find(p.body, `<dd>Failed: ([^<]*)`, "the reason for the failed backup")[1])
		}
		return strings.Contains(p.body, "<dd>Succeeded</dd>") &&
			strings.Contains(strings.ToLower(find(p.body, `<dt>Destination</dt><dd>([^<]*)</dd>`, "the backup destination")[1]), destination)
	}, func() string {
		return fmt.Sprintf("timed out after %s waiting for the backup page to show a successful scheduled backup to %s", patience, destination)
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
		h := admin.until(2*time.Minute, "a version of release "+argument+" with exactly these alerts: "+args[1], func(h health) bool {
			return strings.HasPrefix(h.Version, argument+"-") && slices.Equal(h.Alerts, alerts)
		})
		say("the status route reports version %s, alerts %v", h.Version, h.Alerts)
	case "setup":
		// The first sign-in of a new installation: a wrong password is
		// refused, and so is the default password once it was changed.
		p := admin.stay().post("/admin/login", url.Values{"name": {firstAccount}, "password": {"not the password"}})
		want(p.StatusCode == http.StatusUnauthorized, "sign-in as the first account with a wrong password: status %d, want 401; body: %s", p.StatusCode, p.body)
		admin.signIn()
		p = admin.stay().post("/admin/login", url.Values{"name": {firstAccount}, "password": {defaultPassword}})
		want(p.StatusCode == http.StatusUnauthorized, "sign-in with the default password after it was changed: status %d, want 401; body: %s", p.StatusCode, p.body)
		p = admin.get("/admin/account")
		want(strings.Contains(p.body, `class="qr"`) && strings.Contains(p.body, `class="key"`), "the account page does not show the QR code and the key for setting up a second factor:\n%s", p.body)
		admin.until(time.Minute, "no default_password alert", func(h health) bool { return !slices.Contains(h.Alerts, "default_password") })
	case "updates-off":
		// The run's repository gets new commits while this kiosk's scenes
		// run, and those scenes do not test updates, so automatic updates
		// are turned off on this kiosk.
		admin.signIn()
		p := admin.get("/admin/updates")
		want(strings.Contains(p.body, `name="automatic" checked`), "the Updates page of a new installation does not show automatic updates turned on:\n%s", p.body)
		p = admin.post("/admin/updates", url.Values{"hour": {"2"}, "delay": {"30"}, "day": {"mon"}})
		want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "No updates are installed, including security updates"), "turning off automatic updates: status %d, want 200 with \"No updates are installed, including security updates\"; body: %s", p.StatusCode, p.body)
		say("automatic updates are turned off on this kiosk")
	case "web":
		webServer(admin, kiosk)
	case "update":
		// update KIOSK VERSION: an update started from the Updates page.
		updates(admin, argument)
	case "sources":
		sources(admin, kiosk)
	case "first":
		first(admin, tablet, kiosk, argument)
	case "notifications":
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
		want(p.StatusCode == http.StatusOK, "saving a daily backup schedule with the SSH destination: status %d, want 200; body: %s", p.StatusCode, p.body)
		admin.backedUp("ssh", 100*time.Second)
		p = admin.get("/admin/backup")
		want(strings.Contains(p.body, "<code>"+argument+" ") && strings.Contains(p.body, " SHA256:"), "the backup page does not show the SSH host key of the backup target:\n%s", p.body)
		want(!strings.Contains(p.body, "Scheduled backups are disabled") && !strings.Contains(p.body, "Backups are stored only on this server"),
			"the backup page still shows the notice that scheduled backups are disabled or stored only on this server, although a destination is set")
		say("a scheduled backup was written to %s over SSH", argument)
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
		want(p.StatusCode == http.StatusOK, "saving a daily backup schedule with the SMB destination: status %d, want 200; body: %s", p.StatusCode, p.body)
		want(!strings.Contains(p.body, state("smb-password")), "the response to saving the backup settings contains the SMB password")
		admin.backedUp("smb", 4*time.Minute)
		h := admin.until(90*time.Second, "no alerts", func(h health) bool { return len(h.Alerts) == 0 })
		say("a backup scheduled for %s was written to %s over SMB; alerts %v", at.Format("15:04"), argument, h.Alerts)
	case "download":
		admin.signIn()
		p := admin.get("/admin/backup/download")
		want(p.StatusCode == http.StatusOK && strings.HasPrefix(p.body, "SQLite format 3\x00"),
			"backup download: status %d and %d bytes, want 200 and a body that starts with the SQLite file header", p.StatusCode, len(p.body))
		want(strings.Contains(p.Header.Get("Content-Disposition"), "attachment"), "backup download: the Content-Disposition header does not contain \"attachment\"")
		say("the backup download is a SQLite database of %d bytes", len(p.body))
	case "restore":
		restore(admin, kiosk, argument)
	case "reset":
		admin.signIn()
		p := admin.post("/admin/backup/reset", url.Values{"confirm": {"not-the-name"}})
		want(p.StatusCode != http.StatusAccepted, "a reset confirmed with the wrong host name returned 202 Accepted")
		p = admin.post("/admin/backup/reset", url.Values{"confirm": {kioskHost}})
		want(p.StatusCode == http.StatusAccepted, "reset confirmed with the kiosk's host name: status %d, want 202; body: %s", p.StatusCode, p.body)
		admin.until(time.Minute, "an empty record (nda 0)", func(h health) bool { return h.NDA == 0 })
		admin.signIn()
		p = admin.post("/admin/verify", url.Values{})
		want(strings.Contains(p.body, "Successfully verified "), "verifying the record after the reset: the page does not report a successful verification:\n%s", p.body)
		seq, _ := head(p.body)
		want(seq == 1, "after the reset the chain head is at sequence number %d, want 1 (only the reset event)", seq)
		say("after the reset the record contains one event, and the service restarted without intervention")
	default:
		fail("unknown scene %s", scene)
	}
}

// first plays a day at a new installation: the transport checks, an admin
// setting the kiosk up, a guest checking in and out, and the record of the
// visit. It chooses SSH for backups, so that the page shows the public key
// to install on the target. The enrollment rate limit is used up last.
func first(admin, tablet *browser, kiosk, target string) {
	h := admin.until(time.Minute, "the status \"ok\"", func(h health) bool { return h.Status == "ok" })

	// The transport: HTTP/2 over TLS 1.3 only, the security headers on
	// responses that Caddy proxies, compression by Caddy, and port 80 only
	// redirects.
	p := admin.get("/")
	// The version stays 0 when the response did not come over TLS.
	var version uint16
	if p.TLS != nil {
		version = p.TLS.Version
	}
	want(p.ProtoMajor == 2 && version == tls.VersionTLS13, "GET /: protocol %s, TLS version %x (0 without TLS), want HTTP/2 over TLS 1.3 (304)", p.Proto, version)
	for _, name := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"} {
		want(p.Header.Get(name) != "", "the response to GET / has no %s header", name)
	}
	_, err := handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err != nil, "the kiosk completed a TLS 1.2 handshake, want a refusal (TLS 1.3 only)")
	for _, encoding := range []string{"zstd", "gzip"} {
		p = admin.get("/static/"+h.Version+"/kiosk.js", "Accept-Encoding", encoding)
		want(p.StatusCode == http.StatusOK && p.Header.Get("Content-Encoding") == encoding,
			"kiosk.js requested with Accept-Encoding %s: Content-Encoding %q, status %d, want the requested encoding and 200", encoding, p.Header.Get("Content-Encoding"), p.StatusCode)
		want(strings.Contains(p.Header.Get("Cache-Control"), "immutable"), "the Cache-Control header of kiosk.js does not contain \"immutable\"")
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
		"HTTP request on port 80: status %d, Location %q, want a redirect to the same URL over HTTPS", resp.StatusCode, resp.Header.Get("Location"))

	// A tablet that is not enrolled gets no data and no staff page.
	p = tablet.get("/api/visits/open")
	want(p.StatusCode == http.StatusUnauthorized, "GET /api/visits/open from a tablet that is not enrolled: status %d, want 401", p.StatusCode)
	p = tablet.get("/admin/visits")
	want(p.StatusCode == http.StatusSeeOther && !strings.Contains(p.body, "<table"), "GET /admin/visits without a sign-in: status %d, want 303 and no table in the body", p.StatusCode)

	// An Administrator can also sign in through the Entra ID stand-in.
	newBrowser(kiosk, true).signInWithMicrosoft()

	// The admin signs in, publishes the agreement, and creates an
	// enrollment code for the tablet.
	admin = newBrowser(kiosk, true)
	admin.signIn()
	p = admin.get("/admin/visits")
	want(strings.Contains(p.body, "Scheduled backups are disabled. Visit data is stored only on this server."), "/admin/visits on a new installation does not show the notice \"Scheduled backups are disabled. Visit data is stored only on this server.\"")
	p = admin.post("/admin/nda", url.Values{"text": {ndaText}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "agreement"), "publishing the agreement: status %d, want 200 and a page that contains \"agreement\"; body: %s", p.StatusCode, p.body)
	p = admin.post("/admin/kiosks", url.Values{"site": {"LAB"}, "label": {"Front lobby"}})
	code := find(p.body, `<code class="big">([^<]+)</code>`, "the one-time enrollment code")[1]

	// The tablet enrolls, checks a guest in, checks the guest out, reopens
	// the visit with Undo, and checks the guest out again.
	p = tablet.post("/enroll", url.Values{"code": {code}})
	want(p.StatusCode == http.StatusSeeOther && p.Header.Get("Location") == "/", "enrolling the tablet with the one-time code: status %d, Location %q, want 303 to /", p.StatusCode, p.Header.Get("Location"))
	p = tablet.get("/")
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "kiosk.js"), "GET / from the enrolled tablet: status %d, want 200 and the kiosk page (a body that contains \"kiosk.js\")", p.StatusCode)
	h, ok := admin.ask()
	want(ok && h.NDA != 0, "the status route reports no published agreement: %+v, want a response with nda not 0", h)
	id := visitID()
	p = tablet.json(http.MethodPut, "/api/visits/"+id, map[string]any{
		"nda": h.NDA, "name": guest, "company": "Analytical Engines", "email": "ada@example.com",
		"host": "Charles Babbage", "purpose": "The lab's end-to-end run", "us_person": true,
	})
	want(p.StatusCode == http.StatusCreated, "check-in from the tablet: status %d, want 201; body: %s", p.StatusCode, p.body)
	p = tablet.get("/api/visits/open")
	want(strings.Contains(p.body, id) && strings.Contains(p.body, `"first":"Ada"`) && !strings.Contains(p.body, "Lovelace"),
		"the tablet's list of open visits: want the visit's ID and the first name \"Ada\", and no last name: %s", p.body)
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout", "", nil)
	want(p.StatusCode/100 == 2, "check-out from the tablet: status %d, want 2xx; body: %s", p.StatusCode, p.body)
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout/undo", "", nil)
	want(p.StatusCode/100 == 2, "undo of the check-out from the tablet: status %d, want 2xx; body: %s", p.StatusCode, p.body)
	p = tablet.get("/api/visits/open")
	want(strings.Contains(p.body, id), "the tablet's list of open visits does not contain the visit after Undo: %s", p.body)
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout", "", nil)
	want(p.StatusCode/100 == 2, "second check-out from the tablet: status %d, want 2xx; body: %s", p.StatusCode, p.body)

	// The record as the admin sees it, and its chain head.
	p = admin.get("/admin/visits?q=Lovelace")
	want(strings.Contains(p.body, guest) && strings.Contains(p.body, id), "the search for \"Lovelace\" on /admin/visits does not show the guest's name and the visit's ID:\n%s", p.body)
	p = admin.get("/admin/visits/" + id)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "what a guest sees here stays here"), "the visit's page: want status 200 and the text of the agreement in the body")
	p = admin.get("/admin/export.csv?q=Lovelace")
	want(strings.Contains(p.Header.Get("Content-Type"), "text/csv") && strings.Contains(p.body, guest), "the CSV export for \"Lovelace\": want the content type text/csv and the guest's name in the body: %s", p.body)
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Successfully verified "), "verifying the record: the page does not report a successful verification:\n%s", p.body)
	keep("visit", id)
	cookies := tablet.client.Jar.Cookies(&url.URL{Scheme: "https", Host: kioskHost, Path: "/"})
	want(len(cookies) == 1, "the tablet has %d cookies for the kiosk, want 1", len(cookies))
	keep("tablet", cookies[0].Name+"="+cookies[0].Value)

	// A Host from the directory sees the visits of their own sites only, and
	// none of the Administrator pages.
	p = admin.get("/admin/users")
	hostUser := find(p.body, regexp.QuoteMeta(adHostIs)+`[\s\S]*?action="/admin/users/(\d+)"`, "the directory Host's entry in the list of users")[1]
	p = admin.post("/admin/users/"+hostUser, url.Values{"action": {"edit"}, "host": {"1"}, "site": {"ANNEX"}})
	want(p.StatusCode == http.StatusOK, "assigning the site ANNEX to the Host: status %d, want 200; body: %s", p.StatusCode, p.body)
	host := newBrowser(kiosk, false)
	p = host.post("/admin/login", url.Values{"name": {adHost}, "password": {"not the password"}})
	want(p.StatusCode == http.StatusUnauthorized, "sign-in as the directory Host with a wrong password: status %d, want 401; body: %s", p.StatusCode, p.body)
	p = host.post("/admin/login", url.Values{"name": {"nora"}, "password": {state("directory-password")}})
	want(p.StatusCode == http.StatusUnauthorized, "sign-in as a directory user who is in neither sign-in group: status %d, want 401; body: %s", p.StatusCode, p.body)
	p = host.post("/admin/login", url.Values{"name": {adHost}, "password": {state("directory-password")}})
	want(p.StatusCode == http.StatusSeeOther, "sign-in as the directory Host: status %d, want 303; body: %s", p.StatusCode, p.body)
	p = host.get("/admin/visits?q=Lovelace")
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, guest), "search for the visit by a Host who is not assigned to its site: status %d, want 200 without the guest's name", p.StatusCode)
	p = host.get("/admin/visits/" + id)
	want(p.StatusCode == http.StatusNotFound, "GET of the visit's page by a Host who is not assigned to its site: status %d, want 404", p.StatusCode)
	p = host.get("/admin/export.csv?site=LAB")
	want(p.StatusCode == http.StatusBadRequest && !strings.Contains(p.body, guest), "CSV export of the site LAB by a Host who is not assigned to it: status %d, want 400 without the guest's name", p.StatusCode)
	for _, path := range []string{"/admin/nda", "/admin/kiosks", "/admin/verify", "/admin/backup", "/admin/users", "/admin/sources"} {
		p = host.get(path)
		want(p.StatusCode == http.StatusForbidden, "a Host received status %d from the Administrator page %s, want 403", p.StatusCode, path)
	}
	p = admin.post("/admin/users/"+hostUser, url.Values{"action": {"edit"}, "host": {"1"}, "site": {"LAB", "ANNEX"}})
	want(p.StatusCode == http.StatusOK, "assigning the sites LAB and ANNEX to the Host: status %d, want 200; body: %s", p.StatusCode, p.body)
	p = host.get("/admin/visits?q=Lovelace")
	want(strings.Contains(p.body, guest), "the search by a Host who is assigned to the visit's site does not show the guest's name:\n%s", p.body)
	p = host.get("/admin/export.csv?q=Lovelace")
	want(strings.Contains(p.body, guest), "the CSV export by a Host who is assigned to the visit's site does not contain the guest's name")

	// The Host registers an expected guest for today and answers the US
	// person question for them. The guest finds their name on the tablet,
	// which does not reveal the answer. The check-in sends no answer and
	// consumes the expected-guest entry.
	p = host.get("/admin/expected")
	day := find(p.body, `name="day" required min="(\d{4}-\d{2}-\d{2})"`, "today's date in the day field of the Expected page")[1]
	p = host.post("/admin/expected", url.Values{"site": {"LAB"}, "day": {day}, "name": {expectedGuest},
		"company": {"Apollo Software"}, "host": {adHostIs}, "purpose": {"A design review"}, "us_person": {"yes"}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Successfully registered the guest."), "registering an expected guest: status %d, want 200 with \"Successfully registered the guest.\"; body: %s", p.StatusCode, p.body)
	p = tablet.get("/api/expected")
	entry := find(p.body, `\{"id":"([A-Z2-7]{26})","first":"Margaret","initial":"H"\}`, "the expected guest's entry in the tablet's list")[1]
	want(!strings.Contains(p.body, "Hamilton") && !strings.Contains(p.body, "Apollo"), "the tablet's list of expected guests contains the guest's last name or company, want only a first name and an initial: %s", p.body)
	p = tablet.get("/api/expected/" + entry)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `"name":"`+expectedGuest+`"`) && strings.Contains(p.body, `"host":"`+adHostIs+`"`) && strings.Contains(p.body, `"purpose":"A design review"`) &&
		strings.Contains(p.body, `"answered":true`) && !strings.Contains(p.body, "us_person"),
		"GET of the expected guest's details from the tablet: status %d, want 200 with the name, host, purpose and \"answered\":true, and without us_person; body: %s", p.StatusCode, p.body)
	second := visitID()
	p = tablet.json(http.MethodPut, "/api/visits/"+second, map[string]any{
		"nda": h.NDA, "name": expectedGuest, "company": "Apollo Software", "email": "",
		"host": adHostIs, "purpose": "A design review", "expected": entry,
	})
	want(p.StatusCode == http.StatusCreated, "check-in of the expected guest from the tablet: status %d, want 201; body: %s", p.StatusCode, p.body)
	p = tablet.get("/api/expected")
	want(!strings.Contains(p.body, entry), "the tablet's list of expected guests still contains the entry of the guest who checked in: %s", p.body)
	p = host.get("/admin/expected")
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, expectedGuest), "the Host's Expected page: want status 200 and no entry for the guest who checked in")

	// The guest leaves without checking out on the tablet, and the Host
	// closes the visit.
	p = host.post("/admin/visits/"+second+"/checkout", url.Values{})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Successfully checked out the guest."), "check-out of the visit by the Host: status %d, want 200 with \"Successfully checked out the guest.\"; body: %s", p.StatusCode, p.body)
	p = host.get("/admin/visits/" + second)
	want(strings.Contains(p.body, "Closed by staff"), "the visit's page does not show \"Closed by staff\" after the Host checked the guest out")
	p = tablet.get("/api/visits/open")
	want(!strings.Contains(p.body, second), "the tablet's list of open visits still contains the visit that the Host closed: %s", p.body)

	// The tablet suggests the members of its site's groups in both
	// directories (including a nested group) and the site's Host, and
	// nobody else from either directory.
	p = tablet.get("/")
	for _, name := range []string{"Alan Turing", "Katherine Johnson", entraOnly, adHostIs} {
		want(strings.Contains(p.body, `<option value="`+name+`">`), "the tablet's kiosk page does not list %s among the suggested hosts", name)
	}
	want(strings.Contains(p.body, `list="hosts"`) && strings.Count(p.body, `<option value="Alan Turing">`) == 1 &&
		!strings.Contains(p.body, "Ann Admin") && !strings.Contains(p.body, adGuestOf) && !strings.Contains(p.body, "Nora") && !strings.Contains(p.body, "Lab Admin"),
		"the tablet's kiosk page has no list of suggested hosts, lists a person twice, or lists a person who is neither a member of the site's suggestion groups nor the site's Host")

	// The chain head, after everything this scene wrote.
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Successfully verified "), "verifying the record: the page does not report a successful verification:\n%s", p.body)
	seq, hash := head(p.body)
	keep("head", fmt.Sprintf("%d %s", seq, hash))

	// Choosing SSH with the schedule off makes the service generate its key
	// pair, and the page shows the public key to install on the target.
	form := backupForm("off", "01:00", "ssh")
	form.Set("ssh_host", target)
	form.Set("ssh_user", "backup")
	form.Set("ssh_folder", "backups")
	p = admin.post("/admin/backup", form)
	keep("backup.pub", find(p.body, `<code id="key">(ssh-ed25519 [^<]+)</code>`, "the SSH public key for backups")[1]+"\n")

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
			want(where == "/?enroll=failed", "enrollment with a wrong code: Location %q, want /?enroll=failed", where)
		case try == 6:
			want(where == "/?enroll=wait", "sixth enrollment attempt from one address with a different X-Forwarded-For header each time: Location %q, want /?enroll=wait (rate limited)", where)
		}
	}
	say("a guest checked in and out, an expected guest checked in and was checked out by a Host, the tablet suggests the people of its site, the record verifies at event %d, and the checks of TLS, security headers, compression and the port 80 redirect passed", seq)
}

// registration configures the kiosk's app registration on the Microsoft 365
// page, as an Administrator would: the tenant in a custom cloud with the
// stand-in's three endpoints, a certificate generated on the kiosk, and its
// upload. Until the upload, the tenant rejects the kiosk's token requests.
func registration(admin *browser) {
	p := admin.post("/admin/m365", url.Values{
		"cloud": {"other"}, "tenant": {entraTenant}, "client": {entraClient}, "login": {entraAddress}, "graph": {entraAddress + "/graph"}, "teams": {entraAddress + "/teams"},
	})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Successfully saved the settings.</p>`) && strings.Contains(p.body, "No certificate has been generated"),
		"saving the app registration on the Microsoft 365 page: status %d, want 200 with \"Successfully saved the settings.\" and \"No certificate has been generated\"; body: %s", p.StatusCode, p.body)
	// Entra ID sign-in cannot be turned on before a certificate exists.
	p = admin.post("/admin/sources", url.Values{"oidc_on": {"on"}, "oidc_admins": {entraAdmins}})
	want(p.StatusCode == http.StatusBadRequest && strings.Contains(p.body, "Entra ID: The Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page."),
		"turning on Entra ID sign-in before a certificate exists: status %d, want 400 with the message that the app registration is not configured; body: %s", p.StatusCode, p.body)

	p = admin.post("/admin/m365/certificate", nil)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Successfully generated the certificate."), "generating the certificate: status %d, want 200 with \"Successfully generated the certificate.\"; body: %s", p.StatusCode, p.body)
	p = admin.post("/admin/m365/check", nil)
	want(p.StatusCode == http.StatusBadGateway && strings.Contains(p.body, "the certificate is not registered for this application"),
		"connection check before the certificate was uploaded to the tenant: status %d, want 502 with \"the certificate is not registered for this application\"; body: %s", p.StatusCode, p.body)

	// The upload: the page's download is the certificate without a key.
	p = admin.get("/admin/m365/certificate.cer")
	want(p.StatusCode == http.StatusOK && strings.HasPrefix(p.body, "-----BEGIN CERTIFICATE-----") && !strings.Contains(p.body, "KEY"),
		"certificate download: status %d, want 200 and a PEM certificate without a key; body: %s", p.StatusCode, p.body)
	keep(entraCertificate, p.body)
	p = admin.post("/admin/m365/check", nil)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Successfully connected to Microsoft 365. The certificate was accepted.") &&
		strings.Contains(p.body, "<td>Granted, not in use</td>") && !strings.Contains(p.body, "<td>Granted</td>") && !strings.Contains(p.body, `class="tag off"`),
		"connection check after the certificate was uploaded to the tenant: status %d, want 200 with \"Successfully connected to Microsoft 365. The certificate was accepted.\", permissions shown as \"Granted, not in use\", none shown as \"Granted\" and no element with class \"tag off\"; body: %s", p.StatusCode, p.body)
	say("the kiosk generated its certificate, and the tenant accepted it after the upload")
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
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, "Microsoft"), "the sign-in page of a new installation: want status 200 and no mention of Microsoft")
	registration(admin)
	form := sourcesForm()

	// A directory that cannot be reached is still saved, the page reports
	// the error, and local sign-in keeps working.
	wrong := sourcesForm()
	wrong.Set("ldap_password", "not the reader's password")
	p = admin.post("/admin/sources", wrong)
	want(p.StatusCode == http.StatusBadGateway && strings.Contains(p.body, `<p class="problem" role="alert">Successfully saved the settings.`+"\n") && strings.Contains(p.body, "Failed to connect to Active Directory"),
		"saving the sign-in sources with a wrong password for the directory service account: status %d, want 502 with \"Successfully saved the settings.\" and \"Failed to connect to Active Directory\"; body: %s", p.StatusCode, p.body)
	admin.until(time.Minute, "the directory_failed alert", func(h health) bool { return slices.Contains(h.Alerts, "directory_failed") })
	newBrowser(kiosk, true).signInAnew()

	// Both directories are read. The site's people are the members of its
	// two groups, and a person in both counts once.
	p = admin.post("/admin/sources", form)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Successfully saved the settings.\nSuccessfully synchronized 2 administrators and 1 host from Entra ID.\n"+
		"Successfully synchronized 2 administrators and 2 hosts from Active Directory.\nSuccessfully synchronized suggestion group members: LAB 3."),
		"saving the sign-in sources with both directories on: status %d, want 200 with the connection summary of Entra ID and Active Directory; body: %s", p.StatusCode, p.body)
	want(!strings.Contains(p.body, state("reader-password")), "the response to saving the sign-in sources contains the password of the directory service account")
	admin.until(time.Minute, "no directory_failed alert", func(h health) bool { return !slices.Contains(h.Alerts, "directory_failed") })

	// The registration has exactly the permissions the sign-in needs, and a
	// person in both directories is one account.
	p = admin.get("/admin/m365")
	want(strings.Count(p.body, "<td>Granted</td>") == 2 && !strings.Contains(p.body, `class="tag off"`),
		"the Microsoft 365 page with both sign-in sources on: want exactly 2 permissions shown as \"Granted\" and no element with class \"tag off\":\n%s", p.body)
	p = admin.get("/admin/users")
	want(strings.Count(p.body, "<strong>"+adHostIs+"</strong>") == 1 && strings.Contains(p.body, "<span>Active Directory, Entra ID</span>"),
		"the list of users does not show the Host who is in both directories as one account with the sources \"Active Directory, Entra ID\":\n%s", p.body)

	// The administrative account that is kept separately in each directory
	// has no security identifier and no user principal name in common. The
	// address of the one is the name of the other, and that links the two.
	rows := userRows(p.body, adApartIs)
	want(len(rows) == 1 && strings.Contains(rows[0], "<span>Active Directory, Entra ID</span>") && strings.Contains(rows[0], `value="unlink"`),
		"the list of users does not show the administrative account of both directories as one account with an Unlink button:\n%s", p.body)
	// An Administrator unlinks the two, a sync leaves them unlinked, and a
	// relink makes them one account again.
	p = admin.post("/admin/users/"+find(rows[0], `action="/admin/users/(\d+)"`, "the form of the administrative account")[1], url.Values{"action": {"unlink"}})
	want(p.StatusCode == http.StatusOK && len(userRows(p.body, adApartIs)) == 2 && strings.Contains(p.body, "Successfully unlinked the Entra ID account of "+adApartIs+"."),
		"unlinking the administrative account: status %d, want 200, the notice and two accounts; body: %s", p.StatusCode, p.body)
	p = admin.post("/admin/users", url.Values{"action": {"sync"}})
	rows = userRows(p.body, adApartIs)
	unlinked := slices.IndexFunc(rows, func(row string) bool { return strings.Contains(row, `value="relink"`) })
	want(p.StatusCode == http.StatusOK && len(rows) == 2 && unlinked >= 0,
		"a directory sync after the unlink: status %d, want 200 and still two accounts, one of them with a Relink button; body: %s", p.StatusCode, p.body)
	p = admin.post("/admin/users/"+find(rows[unlinked], `action="/admin/users/(\d+)"`, "the form of the unlinked account")[1], url.Values{"action": {"relink"}})
	want(p.StatusCode == http.StatusOK && len(userRows(p.body, adApartIs)) == 1 && strings.Contains(p.body, "Successfully linked the accounts of "+adApartIs+"."),
		"relinking the administrative account: status %d, want 200, the notice and one account; body: %s", p.StatusCode, p.body)

	// An Administrator from the directory, through a nested group.
	directoryAdmin := newBrowser(kiosk, true)
	p = directoryAdmin.post("/admin/login", url.Values{"name": {adAdmin}, "password": {state("directory-password")}})
	want(p.StatusCode == http.StatusOK && p.Request.URL.Path == "/admin/" && strings.Contains(p.body, `href="/admin/users"`),
		"sign-in as the directory Administrator ended at %s with status %d, want /admin/ with 200 and a link to /admin/users; body: %s", p.Request.URL, p.StatusCode, p.body)
	say("sign-in through Entra ID and through Active Directory is turned on, an administrative account kept separately in each directory is one account, was unlinked and relinked, and an Administrator signed in through Active Directory over LDAPS")
}

// notices tests who is notified of what, through both email channels and in
// Teams.
//
// Through the SMTP server: a test message, the person a Host selected when
// registering an expected guest (at registration and again at check-in),
// and the front desk for a guest who names nobody the site knows.
//
// Through Microsoft 365: a test message, the person a walk-in names, and
// the alerts address when an alert is raised and when it is cleared.
//
// In Teams, in addition to email: a test notification, the person a walk-in
// names, and a person the app is not installed for, who is counted and
// still notified by email.
//
// The scene turns email and Teams off at the end and saves the new chain
// head, because it wrote to the record.
func notices(admin *browser, kiosk string) {
	admin.signIn()
	sent := func(what string, form url.Values, said string) {
		p := admin.post("/admin/notifications"+what, form)
		want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">`+said), "the Notifications page did not return 200 with the notice \"%s\": status %d; body: %s", said, p.StatusCode, p.body)
	}
	tablet := newBrowser(kiosk, false)
	name, value, _ := strings.Cut(state("tablet"), "=")
	tablet.client.Jar.SetCookies(&url.URL{Scheme: "https", Host: kioskHost, Path: "/"},
		[]*http.Cookie{{Name: name, Value: value, Path: "/", Secure: true}})
	h, ok := admin.ask()
	want(ok && h.NDA != 0, "the status route reports no published agreement: %+v, want a response with nda not 0", h)
	arrive := func(guest, visiting, entry string) {
		form := map[string]any{"nda": h.NDA, "name": guest, "company": "Flight Research", "email": "", "host": visiting, "purpose": "A review"}
		if entry == "" {
			form["us_person"] = true
		} else {
			form["expected"] = entry
		}
		p := tablet.json(http.MethodPut, "/api/visits/"+visitID(), form)
		want(p.StatusCode == http.StatusCreated, "check-in of %s from the tablet: status %d, want 201; body: %s", guest, p.StatusCode, p.body)
	}

	// Through the SMTP server, with its CA certificate entered on the page.
	sent("", url.Values{"way": {"smtp"}, "from": {mailFrom}, "smtp_host": {mailHost}, "smtp_security": {"starttls"},
		"smtp_ca": {state("mail-ca.pem")}, "alerts": {mailAlerts}}, "Successfully saved the settings. Send a test email to verify delivery.")
	sent("/test", url.Values{"to": {entraAdmin}}, "Successfully sent a test email to "+entraAdmin+".")
	m := told(smtpSink, entraAdmin, "Test email from")
	want(strings.Contains(m.Text, "Email delivery is working"), "the test email received over SMTP does not contain \"Email delivery is working\":\n%s", m.Text)
	p := admin.post("/admin/sites", url.Values{"code": {"LAB"}, "name": {"The Lab"}, "zone": {zone}, "desk": {mailDesk}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Successfully saved site LAB."), "saving the site LAB with a front desk address: status %d, want 200 with \"Successfully saved site LAB.\"; body: %s", p.StatusCode, p.body)

	// The Host registers an expected guest for one of the site's people, who
	// is notified at once and again when the guest checks in.
	host := newBrowser(kiosk, false)
	p = host.post("/admin/login", url.Values{"name": {adHost}, "password": {state("directory-password")}})
	want(p.StatusCode == http.StatusSeeOther, "sign-in as the directory Host: status %d, want 303; body: %s", p.StatusCode, p.body)
	p = host.get("/admin/expected")
	day := find(p.body, `name="day" required min="(\d{4}-\d{2}-\d{2})"`, "today's date in the day field of the Expected page")[1]
	p = host.post("/admin/expected", url.Values{"site": {"LAB"}, "day": {day}, "name": {"Annie Easley"},
		"company": {"Flight Research"}, "host": {entraOnly}, "purpose": {"A review"}, "us_person": {"yes"}})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "Successfully registered the guest. "+entraOnly+" is notified by email now, and again when the guest checks in."),
		"registering an expected guest for a person in the site's suggestion groups: status %d, want 200 with \"Successfully registered the guest.\" and the notice that the person is notified by email; body: %s", p.StatusCode, p.body)
	m = told(smtpSink, "dorothy@lab.test", "Annie Easley is scheduled to visit you")
	want(strings.Contains(m.Text, "Registered by: "+adHostIs) && strings.Contains(m.Text, "Site: The Lab"), "the email about a scheduled guest does not contain the expected \"Registered by\" and \"Site\" lines:\n%s", m.Text)
	p = tablet.get("/api/expected")
	entry := find(p.body, `\{"id":"([A-Z2-7]{26})","first":"Annie","initial":"E"\}`, "the expected guest's entry in the tablet's list")[1]
	arrive("Annie Easley", entraOnly, entry)
	m = told(smtpSink, "dorothy@lab.test", "Annie Easley has arrived")
	want(strings.Contains(m.Text, "Registered by: "+adHostIs) && strings.Contains(m.Text, "Company: Flight Research"), "the email about the arrival of the expected guest does not contain the expected \"Registered by\" and \"Company\" lines:\n%s", m.Text)

	// The arrival of a guest who names nobody the site knows goes to the
	// site's front desk.
	arrive("Mary Jackson", "Charles Babbage", "")
	m = told(smtpSink, mailDesk, "Mary Jackson has arrived for Charles Babbage")
	want(strings.Contains(m.Text, "Host: Charles Babbage"), "the arrival email to the front desk does not contain \"Host: Charles Babbage\":\n%s", m.Text)

	// Through Microsoft 365, as the one mailbox Exchange Online allows the
	// registration to send as. A walk-in names one of the site's people, who
	// is in both directories as one person.
	sent("", url.Values{"way": {"graph"}, "from": {mailFrom}, "alerts": {mailAlerts}}, "Successfully saved the settings. Send a test email to verify delivery.")
	sent("/test", url.Values{"to": {entraAdmin}}, "Successfully sent a test email to "+entraAdmin+".")
	told(graphSink, entraAdmin, "Test email from")
	arrive("Christine Darden", "Alan Turing", "")
	m = told(graphSink, "alan@lab.test", "Christine Darden has arrived")
	want(strings.Contains(m.Text, "You received this notification because the guest entered your name"), "the arrival email to the person named by a walk-in guest does not contain \"You received this notification because the guest entered your name\":\n%s", m.Text)

	// A raised alert is emailed to the alerts address within the next
	// minute, and so is its clearing.
	wrong := sourcesForm()
	wrong.Set("ldap_password", "not the reader's password")
	p = admin.post("/admin/sources", wrong)
	want(p.StatusCode == http.StatusBadGateway, "saving the sign-in sources with a wrong password for the directory service account: status %d, want 502; body: %s", p.StatusCode, p.body)
	admin.until(time.Minute, "the directory_failed alert", func(h health) bool { return slices.Contains(h.Alerts, "directory_failed") })
	m = told(graphSink, mailAlerts, "alert raised")
	want(strings.Contains(m.Text, "Raised: The last synchronization of"), "the email about a raised alert does not contain \"Raised: The last synchronization of\":\n%s", m.Text)
	p = admin.post("/admin/sources", sourcesForm())
	want(p.StatusCode == http.StatusOK, "saving the sign-in sources with the correct password again: status %d, want 200; body: %s", p.StatusCode, p.body)
	admin.until(time.Minute, "no directory_failed alert", func(h health) bool { return !slices.Contains(h.Alerts, "directory_failed") })
	m = told(graphSink, mailAlerts, "alert cleared")
	want(strings.Contains(m.Text, "Cleared: The last synchronization of"), "the email about a cleared alert does not contain \"Cleared: The last synchronization of\":\n%s", m.Text)

	// In Teams, in addition to email. The kiosk provides the Teams app
	// package for its registration. The test notification goes to the user
	// who requests it: here, an Administrator signed in through Microsoft.
	p = admin.get("/admin/m365/teams.zip")
	want(p.StatusCode == http.StatusOK && strings.HasPrefix(p.body, "PK"), "download of the Teams app package: status %d, want 200 and a ZIP file", p.StatusCode)
	sent("", url.Values{"way": {"graph"}, "from": {mailFrom}, "alerts": {mailAlerts}, "teams": {"on"}}, "Successfully saved the settings. Send a test email to verify delivery.")
	p = admin.post("/admin/notifications/teams", url.Values{})
	want(p.StatusCode == http.StatusBadRequest && strings.Contains(p.body, "This account has no Entra ID or Active Directory identity"), "Teams test notification requested by a local account: status %d, want 400 with \"This account has no Entra ID or Active Directory identity\"; body: %s", p.StatusCode, p.body)
	entra := newBrowser(kiosk, true)
	entra.signInWithMicrosoft()
	p = entra.post("/admin/notifications/teams", url.Values{})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `role="status">Successfully sent a test notification.`), "Teams test notification requested by an Administrator signed in through Microsoft: status %d, want 200 with \"Successfully sent a test notification.\"; body: %s", p.StatusCode, p.body)
	noted(entraAdmin, "testNotification", "")

	// A walk-in names one of the site's people, who is notified both ways.
	// The app is not installed for the next person named: the email reaches
	// her, Teams rejects her, and the rejection is counted without raising
	// an alert.
	arrive("Katherine Johnson", "Alan Turing", "")
	a := noted("alan@lab.test", "guestArrived", "Katherine Johnson")
	want(a.Topic == "The Lab" && strings.Contains(a.Preview, "Katherine Johnson from Flight Research checked in at The Lab"), "the Teams notification of an arrival is %+v, want the topic \"The Lab\" and a preview that names the guest, the company and the site", a)
	told(graphSink, "alan@lab.test", "Katherine Johnson has arrived")
	arrive("Gladys West", entraOnly, "")
	told(graphSink, "dorothy@lab.test", "Gladys West has arrived")
	eventually(time.Minute, func() bool {
		p = admin.get("/admin/notifications")
		return strings.Contains(p.body, "Rejected by Teams in the last seven days: 1 user.")
	}, func() string {
		return "the Notifications page did not show \"Rejected by Teams in the last seven days: 1 user.\" within 1 minute:\n" + p.body
	})
	h, ok = admin.ask()
	want(ok && len(h.Alerts) == 0, "status route after Teams rejected a user: %+v, want a response with no alerts", h)

	// Turn email and Teams off again for the scenes that follow, and check
	// that no alert is active.
	sent("", url.Values{"alerts": {mailAlerts}}, "Successfully saved the settings.</p>")
	admin.until(time.Minute, "no alerts", func(h health) bool { return len(h.Alerts) == 0 })
	p = admin.post("/admin/verify", url.Values{})
	want(strings.Contains(p.body, "Successfully verified "), "verifying the record: the page does not report a successful verification:\n%s", p.body)
	seq, hash := head(p.body)
	keep("head", fmt.Sprintf("%d %s", seq, hash))
	say("email notifications were delivered over SMTP and through Microsoft 365: a person was notified of a scheduled guest and of the arrival, the front desk was notified of a guest whose host the site does not know, and the alerts address was notified of a raised and a cleared alert; a person was also notified in Teams")
}

// restore uploads the snapshot from the backup target to a newly built
// kiosk, and checks that the first kiosk's record is in it.
func restore(admin *browser, kiosk, file string) {
	// A kiosk that nobody has signed in to yet answers, and reports the
	// default password of its first account, so its status is "degraded".
	h := admin.until(time.Minute, "the status of a new installation (\"degraded\", with the alert default_password)", func(h health) bool {
		return h.Status == "degraded" && slices.Contains(h.Alerts, "default_password")
	})
	want(h.NDA == 0, "the new kiosk has a published agreement before the restore: %+v, want nda 0", h)
	admin.signIn()

	upload := func(confirm string) page {
		return admin.upload("/admin/backup/restore", "confirm", confirm, "file", file)
	}
	p := upload("not-the-name")
	want(p.StatusCode != http.StatusAccepted, "a restore confirmed with the wrong host name returned 202 Accepted")
	p = upload(kioskHost)
	want(p.StatusCode == http.StatusAccepted, "restore confirmed with the kiosk's host name: status %d, want 202; body: %s", p.StatusCode, p.body)

	// The service exits, the supervisor restarts it, and on that start the
	// service moves the uploaded database into place.
	admin.until(time.Minute, "the restored agreement (nda not 0)", func(h health) bool { return h.NDA != 0 })
	p = admin.stay().get("/admin/visits")
	want(p.StatusCode == http.StatusSeeOther, "GET /admin/visits with the session from before the restore: status %d, want 303 (the session is no longer valid)", p.StatusCode)
	admin = newBrowser(kiosk, true)
	admin.signIn()

	var seq int64
	var hash string
	_, err := fmt.Sscanf(state("head"), "%d %s", &seq, &hash)
	must(err)
	p = admin.post("/admin/verify", url.Values{"seq": {strconv.FormatInt(seq, 10)}, "hash": {hash}})
	want(strings.Contains(p.body, "Successfully verified ") && strings.Contains(p.body, "The recorded chain head is present."),
		"verifying the restored record against the chain head saved from the first kiosk: the page does not report a successful verification and \"The recorded chain head is present.\":\n%s", p.body)
	now, _ := head(p.body)
	want(now == seq+1, "the restored chain ends at event %d, want %d (the saved chain head plus the restore event)", now, seq+1)
	p = admin.get("/admin/visits/" + state("visit"))
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, guest), "the page of the first kiosk's visit at the rebuilt kiosk: want status 200 and the guest's name in the body")

	// The first kiosk's tablet is enrolled here too: its enrollment is in
	// the record, and the tablet stores nothing but the cookie.
	tablet := newBrowser(kiosk, false)
	name, value, _ := strings.Cut(state("tablet"), "=")
	tablet.client.Jar.SetCookies(&url.URL{Scheme: "https", Host: kioskHost, Path: "/"},
		[]*http.Cookie{{Name: name, Value: value, Path: "/", Secure: true}})
	p = tablet.get("/api/visits/open")
	want(p.StatusCode == http.StatusOK, "GET /api/visits/open at the rebuilt kiosk with the cookie of the first kiosk's tablet: status %d, want 200", p.StatusCode)
	say("the rebuilt kiosk serves the first kiosk's record, the record verifies against the saved chain head, and the restore is event %d", now)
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
	// The root job watches for requests throughout each minute, so the result
	// arrives within seconds.
	eventually(30*time.Second, func() bool {
		p, err := b.try(http.MethodGet, path, "", nil)
		if err != nil || p.StatusCode != http.StatusOK || strings.Contains(p.body, `id="answer"`) || strings.Contains(p.body, "Status is not available yet") {
			return false
		}
		// The layout always contains the notice element, even when it is
		// empty, so remove the empty one before checking for a problem.
		said := strings.ReplaceAll(p.body, `<p class="problem" role="alert"></p>`, "")
		want(!strings.Contains(said, `class="problem"`), "the root job reported a problem with the change requested on %s:\n%s", path, p.body)
		return true
	}, func() string {
		return "timed out after 30 seconds waiting for the root job to apply the change requested on " + path
	})
}

// webServer plays an Administrator on the Web server and TLS Certificate
// pages, and a client that checks how the web server then behaves.
func webServer(admin *browser, kiosk string) {
	admin.signIn()

	// As provisioned: TLS 1.3 only, the post-quantum hybrid key exchange,
	// and any host name accepted.
	_, err := handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err != nil, "a new installation completed a TLS 1.2 handshake, want a refusal (TLS 1.3 only)")
	agreed, err := handshake(kiosk, kioskHost, 0)
	must(err)
	want(agreed.Version == tls.VersionTLS13 && agreed.CurveID == tls.X25519MLKEM768,
		"handshake with a new installation: TLS version %x, key exchange group %v, want TLS 1.3 (304) with X25519MLKEM768", agreed.Version, agreed.CurveID)
	want(answers(kiosk, kiosk), "a new installation does not respond to a request that uses its address as the host name")
	p := admin.get("/admin/web")
	want(strings.Contains(p.body, `name="tls" value="1.3" checked`) && strings.Contains(p.body, "<dt>Current</dt><dd><code>"+kioskHost+"</code></dd>"),
		"the Web server page does not show the defaults (TLS 1.3 selected, the kiosk's host name as the current name):\n%s", p.body)

	// The page rejects a name list that would lock out the current browser.
	// Then TLS 1.2 is turned on and the names are restricted to this one.
	form := url.Values{"tls": {"1.2"}, "group": {"x25519mlkem768", "x25519", "secp256r1"}, "compress": {"zstd", "gzip"},
		"suite": {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
		"names": {"elsewhere.lab.test"}, "restrict": {"on"}}
	p = admin.post("/admin/web", form)
	want(p.StatusCode == http.StatusBadRequest && strings.Contains(p.body, "this page was opened as "+kioskHost),
		"saving a list of host names that excludes the name this browser uses: status %d, want 400 with \"this page was opened as\" and the kiosk's host name", p.StatusCode)
	form.Set("names", kioskHost)
	p = admin.post("/admin/web", form)
	want(p.StatusCode == http.StatusOK, "saving the Web server page with TLS 1.2 on and the host names restricted: status %d, want 200; body: %s", p.StatusCode, p.body)
	admin.applied("/admin/web")
	agreed, err = handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err == nil && agreed.Version == tls.VersionTLS12, "TLS 1.2 handshake after TLS 1.2 was turned on: error %v, TLS version %x, want no error and TLS 1.2 (303)", err, agreed.Version)
	want(answers(kiosk, kioskHost), "the kiosk no longer responds to a request for its host name after the host names were restricted")
	want(!answers(kiosk, kiosk), "the kiosk still responds to a request that uses its address as the host name, although the host names are restricted")
	say("the web server applied TLS 1.2 and the single host name saved on the Web server page, and does not serve a request for any other name")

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
	want(p.StatusCode == http.StatusUnprocessableEntity && strings.Contains(p.body, "password-protected"), "uploading a password-protected PFX file without its password: status %d, want 422 with \"password-protected\"", p.StatusCode)
	p = upload(filepath.Join(lab, "state", "short.pfx"), state("pfx-password"))
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, "PRIVATE KEY"), "uploading the PFX file with its password: status %d, want 200 and no private key in the response; body: %s", p.StatusCode, p.body)
	admin.applied("/admin/certificate")
	short := served()
	want(!short.Equal(long) && time.Until(short.NotAfter) < 11*24*time.Hour, "the web server does not serve the certificate from the uploaded PFX file: the served certificate expires %s, want a different certificate that expires in less than 11 days", short.NotAfter)
	p = admin.get("/admin/certificate")
	want(strings.Contains(p.body, "<code>"+kioskHost+"</code>") && strings.Contains(p.body, "visitor-kiosk lab authority"), "the TLS Certificate page does not show the kiosk's host name and \"visitor-kiosk lab authority\" for the served certificate:\n%s", p.body)

	// And one as PEM with the bag attributes OpenSSL writes before each part.
	p = upload(filepath.Join(lab, "state", "long.pem"), "")
	want(p.StatusCode == http.StatusOK, "uploading the PEM file: status %d, want 200; body: %s", p.StatusCode, p.body)
	admin.applied("/admin/certificate")
	want(served().Equal(long), "the web server does not serve the certificate from the uploaded PEM file")
	say("the web server serves a certificate uploaded as a password-protected PFX file, and then one uploaded as PEM with bag attributes")
}

// updates plays an Administrator on the Updates page, on a kiosk whose
// update schedule is off: an update check, and a manual update run, which
// installs the named release. The page tracks both and shows the output of
// each.
func updates(admin *browser, version string) {
	admin.signIn()
	// An update check names the available release and builds nothing.
	p := admin.post("/admin/updates/check", url.Values{})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "In progress"), "starting an update check: status %d, want 200 with \"In progress\"; body: %s", p.StatusCode, p.body)
	// shows polls the page until wanted returns true.
	shows := func(patience time.Duration, failure string, wanted func() bool) {
		eventually(patience, func() bool { p = admin.get("/admin/updates"); return wanted() },
			func() string { return failure + ":\n" + p.body })
	}
	shows(20*time.Second, "the update check did not start within 20 seconds: the Updates page does not show \"Checking for package upgrades\"", func() bool {
		return strings.Contains(p.body, "Checking for package upgrades")
	})
	shows(2*time.Minute, "the Updates page did not show the available release as the result of the update check within 2 minutes", func() bool {
		return strings.Contains(p.body, "Update available: "+version+".") && !strings.Contains(p.body, "In progress")
	})
	p = admin.post("/admin/updates/run", url.Values{})
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "In progress"), "starting an update run: status %d, want 200 with \"In progress\"; body: %s", p.StatusCode, p.body)
	// The root job starts the update within seconds, not at the next minute,
	// and the page shows the run's output while it works.
	shows(20*time.Second, "the update run did not start within 20 seconds: the Updates page does not show \"Upgrading system packages\"", func() bool {
		return strings.Contains(p.body, "Upgrading system packages")
	})
	h := admin.until(10*time.Minute, "a version of release "+version, func(h health) bool { return strings.HasPrefix(h.Version, version+"-") })
	// The run writes its notes after the new release responds.
	shows(2*time.Minute, "the Updates page did not show within 2 minutes that the new version is running", func() bool {
		return strings.Contains(p.body, "<code>"+h.Version+"</code>") && strings.Contains(p.body, " is running.</li>")
	})
	// The console shows only one run: the output of the earlier update
	// check is gone.
	want(!strings.Contains(p.body, "Update available: "), "the console on the Updates page still shows the output of the earlier update check (\"Update available: \"):\n%s", p.body)
	say("an update run started from the Updates page installed version %s", h.Version)
}
