package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/ldaptest"
	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/smtptest"
	"github.com/agentoranger/belvedere/internal/syslogtest"
)

// repository serves the lab's repository without authentication, like a
// public repository, and beside it the lab's module proxies (see
// e2e-builder.sh). All are the files as they are on disk: all a fetch over
// the dumb HTTP protocol needs, and all the module proxy protocol is.
func repository() {
	mux := http.NewServeMux()
	for _, folder := range []string{"visitor.git", "changing.git", "proxy", "newer", "good", "server"} {
		mux.Handle("/"+folder+"/", http.StripPrefix("/"+folder+"/", http.FileServer(http.Dir(filepath.Join(lab, folder)))))
	}
	server := &http.Server{Addr: ":" + repositoryPort, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	must(server.ListenAndServe())
}

// entraAddress is the base URL of the stand-in for Entra ID and its tenant.
var entraAddress = "https://" + net.JoinHostPort(idpHost, idpPort)

// idp serves the stand-in for Entra ID and its tenant over HTTPS, and signs
// in every request as the lab's single admin. The registration's certificate
// is the one a scene uploaded and saved.
func idp() {
	provider, err := oidctest.New(entraTenant, entraClient, "https://"+kioskHost+"/admin/callback")
	must(err)
	provider.Base = entraAddress
	provider.User = entraAdmin
	provider.Name = "Lab Admin"
	provider.Permissions = []string{oidctest.GroupMemberReadAll, oidctest.UserReadBasicAll, oidctest.SitesSelected}
	// One SharePoint site with a write grant and the visitor log list as the
	// guide sets it up: these columns and an index on Title.
	text, moment, number, yesNo := oidctest.TextColumn, oidctest.MomentColumn, oidctest.NumberColumn, oidctest.BooleanColumn
	provider.Sites = []*oidctest.Site{{Host: listHost, Path: listPath, Grant: "write", Lists: []*oidctest.SiteList{{Name: listName, Indexed: true, Columns: map[string]string{
		"VisitSite": text, "CheckedIn": moment, "VisitorName": text, "VisitorCompany": text, "VisitorEmail": text, "VisitHost": text, "VisitPurpose": text,
		"USPerson": yesNo, "NDAVersion": number, "VisitState": text, "VisitEnded": moment, "KioskID": number, "DetailsPurged": yesNo,
	}}}}}
	go follow(provider.Writings, func(w oidctest.Written) { record(listSink, w) })
	// Exchange Online allows the registration to send as the one mailbox.
	provider.Mailboxes = map[string]bool{mailFrom: true}
	go follow(provider.Mail, func(m oidctest.Sent) { took(graphSink, m.To, m.Message) })
	// The Teams app is installed for the lab's admin and one of the site's
	// people, as a tenant's app setup policy would do.
	provider.Installed = map[string]bool{entraAdmin: true, "alan@lab.test": true}
	go follow(provider.Activities, func(a oidctest.Activity) { record(teamsSink, a) })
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

// follow passes everything a stand-in accepts to each, in the order of
// arrival, and never returns. list returns all that it accepted so far.
func follow[T any](list func() []T, each func(T)) {
	for seen := 0; ; time.Sleep(200 * time.Millisecond) {
		for _, item := range list()[seen:] {
			each(item)
			seen++
		}
	}
}

// recorded returns every item that a stand-in recorded in a sink so far.
func recorded[T any](sink string) []T {
	body, _ := os.ReadFile(filepath.Join(lab, "state", sink))
	var items []T
	for line := range strings.Lines(string(body)) {
		var item T
		// The last line may not be complete yet.
		if json.Unmarshal([]byte(line), &item) == nil {
			items = append(items, item)
		}
	}
	return items
}

// awaited waits up to two minutes for an item that a stand-in recorded in a
// sink and that fits, and returns the first one. If none arrives, it fails
// the run with the message said returns.
func awaited[T any](sink string, fits func(T) bool, said func() string) T {
	var found T
	eventually(2*time.Minute, func() bool {
		items := recorded[T](sink)
		i := slices.IndexFunc(items, fits)
		if i >= 0 {
			found = items[i]
		}
		return i >= 0
	}, said)
	return found
}

// noted waits for a Teams notification of a given activity type for a
// user, about a given guest if one is named, and returns it.
func noted(person, kind, guest string) oidctest.Activity {
	return awaited(teamsSink, func(a oidctest.Activity) bool {
		return a.Person == person && a.Kind == kind && (guest == "" || a.Values["guest"] == guest)
	}, func() string {
		about := ""
		if guest != "" {
			about = " about the guest " + guest
		}
		return fmt.Sprintf("no Teams notification of type %s for %s%s arrived within 2 minutes", kind, person, about)
	})
}

// told waits for a message that a stand-in accepted for an address, with a
// subject that contains the given text, and returns it.
func told(sink, to, subject string) taken {
	return awaited(sink, func(m taken) bool { return m.To == to && strings.Contains(m.Subject, subject) }, func() string {
		return fmt.Sprintf("no message to %s with a subject containing %q was recorded in the state file %s within 2 minutes", to, subject, sink)
	})
}

// mailServer serves the SMTP stand-in over STARTTLS with a self-signed
// certificate, saves its CA for the scene that pastes it into the
// Notifications page, and records every accepted message.
func mailServer() {
	server, err := smtptest.Start(":587", smtptest.StartTLS, mailHost)
	must(err)
	keep("mail-ca.pem", string(server.CA()))
	follow(server.Messages, func(m smtptest.Message) { took(smtpSink, m.To[0], m.Data) })
}

// The lab's syslog collector: its host name, and the state file where it
// records the messages it accepted.
const (
	syslogHost = "syslog.lab.test"
	syslogSink = "syslog-took"
)

// collector serves the syslog stand-in over TLS on the RFC 5425 port with a
// self-signed certificate, saves its CA for the scene that pastes it into
// the Auditing page, accepts only a sender with a certificate from the lab's
// CA, and records every accepted message.
func collector() {
	server, err := syslogtest.Start(":6514", syslogtest.TLS, syslogHost)
	must(err)
	server.Require([]byte(readFile(filepath.Join(lab, "pki", "ca.pem"))))
	keep("syslog-ca.pem", string(server.CA()))
	// As follow, but checking for rejected messages every round, even one
	// in which nothing arrived.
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
	return awaited(syslogSink, func(line syslogtest.Line) bool { return strings.Contains(line.Text, words) }, func() string {
		return fmt.Sprintf("no log line containing %s reached the syslog collector within 2 minutes", words)
	})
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
	return awaited(listSink, fits, func() string { return "timed out after 2 minutes waiting for a write to the SharePoint list: " + what })
}
