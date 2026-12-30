package admin

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/system"
)

// clientCA makes a certificate authority for client certificates, and returns
// its certificate as the PEM text an Administrator pastes and the fingerprint
// that names it in the form's fields.
func clientCA(t *testing.T, f *fixture) (text, print string) {
	t.Helper()
	authority, _ := newAuthority(t, f.now)
	return string(chainPEM(authority)), system.Print(system.Trust(authority).Certificate)
}

// under sends a request as a browser that opened the page under the hostname.
func under(host string) func(*http.Request) {
	return func(r *http.Request) { r.Host = host }
}

func TestWebServerSeparateHostnamesAndClientCertificates(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	defaults := system.Defaults().Web
	f.rootStatus(system.Status{Web: system.WebState{Active: &defaults}})
	both, err := certs.SelfSigned([]string{"visitor.example.com", "kiosk.example.com", "tablet.example.com"}, "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.rootServes(both)

	body := f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`name="split">`, `<select name="clients" aria-describedby="clients-hint"><option value="" selected>Disabled (default)</option>`,
		`<legend>Add a CA Certificate</legend>`, `<dt>Client certificates</dt><dd class="lines">Disabled</dd>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(body, "<legend>Trusted CA Certificate</legend>") {
		t.Error("the page shows a trusted CA certificate before one was added")
	}

	with := func(changes ...string) url.Values {
		form := url.Values{"tls": {"1.3"}, "group": defaults.Groups, "pqc": {"prefer"}, "hsts": {"on"}, "hsts_age": {"63072000"},
			"hsts_subdomains": {"on"}, "admin_networks": {""}, "clients": {""}, "restrict": {"on"}, "strict_sni": {"on"},
			"names": {"visitor.example.com\nkiosk.example.com"}}
		// Only the ticks of the CA certificates come several to a name.
		for i := 0; i < len(changes); i += 2 {
			if strings.HasPrefix(changes[i], "ca_") {
				form.Add(changes[i], changes[i+1])
			} else {
				form.Set(changes[i], changes[i+1])
			}
		}
		return form
	}
	split := func(changes ...string) url.Values {
		return with(append([]string{"split", "on", "admin_names", "visitor.example.com", "kiosk_names", "kiosk.example.com"}, changes...)...)
	}
	first, print := clientCA(t, f)
	// As the page writes the pasted text into its field.
	shown := strings.ReplaceAll(strings.TrimSpace(first), "+", "&#43;")
	second, other := clientCA(t, f)
	key, _, _ := certs.Request([]string{"client.example.com"}, "", "")
	secret, err := certs.KeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	_, issue := newAuthority(t, f.now)
	leaf := string(chainPEM(issue(key.Public(), "client.example.com", f.now.Add(-1), f.now.AddDate(1, 0, 0))))
	for _, refused := range []struct {
		want string
		form url.Values
		edit []func(*http.Request)
	}{
		{"Kiosk hostnames: at least one hostname is required.", with("split", "on", "admin_names", "visitor.example.com"), nil},
		{"The hostname kiosk.example.com is assigned to both Administration and Kiosk.",
			with("split", "on", "admin_names", "visitor.example.com kiosk.example.com", "kiosk_names", "kiosk.example.com"), nil},
		{"The hostname desk.example.com is assigned, but it is not in the list of hostnames.", split("admin_names", "visitor.example.com desk.example.com"), nil},
		{"Unknown choice of client certificates.", with("clients", "sometimes"), nil},
		{"Client certificates for all hostnames require at least one CA certificate that is trusted there.", with("clients", "required"), nil},
		{"Client certificates for all hostnames require at least one CA certificate that is trusted there.", with("clients", "optional", "ca_new", first), nil},
		{"Client certificates for the Kiosk hostnames require at least one CA certificate that is trusted there.",
			split("kiosk_clients", "required", "ca_new", first, "ca_admin", "new"), nil},
		{"The text holds a private key.", with("ca_new", string(secret)), nil},
		{"client.example.com is not a CA certificate.", with("ca_new", leaf), nil},
		{"The text holds more than one certificate.", with("ca_new", first+second, "ca_shared", "new"), nil},
		{"Failed to save the settings: this page was opened as kiosk.example.com, which is not an Administration hostname.", split(), []func(*http.Request){under("kiosk.example.com")}},
	} {
		w := f.request("POST", "/admin/web", session, refused.form, refused.edit...)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), refused.want) || f.system.Request().Serial != 0 {
			t.Errorf("choices that must be refused with %q: status %d, want 400 and nothing saved", refused.want, w.Code)
		}
		// What was pasted and refused stays in its field, read or not, and
		// no key does.
		if pasted := refused.form.Get("ca_new"); strings.HasPrefix(pasted, first) && !strings.Contains(w.Body.String(), shown) {
			t.Errorf("the page of the refusal %q lost the pasted certificate", refused.want)
		}
		if strings.Contains(w.Body.String(), "PRIVATE KEY-----") {
			t.Errorf("the page of the refusal %q sends a private key back", refused.want)
		}
		// The trust ticked for it stays with it: the next paste would
		// otherwise be saved as trusted nowhere.
		if ticked := `name="ca_shared" value="new" checked`; strings.Contains(w.Body.String(), ticked) != (refused.form.Get("ca_shared") == "new") {
			t.Errorf("the page of the refusal %q does not show the trust of the pasted certificate as it was sent", refused.want)
		}
	}

	// The sign-in with Microsoft returns to the public address, so that one
	// stays a hostname of the staff pages, on this page and under Settings.
	if err := f.settings.SaveGeneral(t.Context(), settings.General{Organization: "Example Aerospace", Address: "https://kiosk.example.com"}); err != nil {
		t.Fatal(err)
	}
	if w := f.request("POST", "/admin/web", session, split()); w.Code != http.StatusBadRequest || f.system.Request().Serial != 0 ||
		!strings.Contains(w.Body.String(), "Failed to save the settings: the public address, https://kiosk.example.com, is not an Administration hostname") {
		t.Errorf("separating hostnames with the public address on the kiosk's: status %d, want 400 and nothing saved", w.Code)
	}
	if err := f.settings.SaveGeneral(t.Context(), settings.General{Organization: "Example Aerospace", Address: origin}); err != nil {
		t.Fatal(err)
	}

	// One certificate serves every hostname: without one that covers them
	// all, the hostnames stay together.
	single, err := certs.SelfSigned([]string{"visitor.example.com"}, "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.rootServes(single)
	if w := f.request("POST", "/admin/web", session, split()); w.Code != http.StatusBadRequest || f.system.Request().Serial != 0 ||
		!strings.Contains(w.Body.String(), "The certificate does not cover kiosk.example.com. Separate hostnames require one certificate that covers every listed hostname.") {
		t.Errorf("separating hostnames that the certificate does not cover: status %d, want 400 and nothing saved", w.Code)
	}
	f.rootServes(both)

	// A preview keeps the pasted certificate and where it is to be trusted,
	// and says what the change means, without saving.
	w := f.request("POST", "/admin/web", session, split("preview", "1", "admin_clients", "required", "ca_new", first, "ca_admin", "new"))
	for _, want := range []string{
		shown, `name="ca_admin" value="new" checked`, `name="ca_kiosk" value="new">`,
		`<span><code>visitor.example.com</code> Administration</span><span><code>kiosk.example.com</code> Kiosk</span>`,
		`<span>Administration: Required &middot; 1 trusted CA</span><span>Kiosk: Disabled</span>`,
		"<span>connections to the staff pages without a certificate from a trusted CA</span>",
		"Staff sign in again under an Administration hostname", "A tablet that was enrolled under another hostname than a Kiosk hostname must be enrolled again.",
		"The redirect URI registered with Microsoft Entra ID must be the public address under Settings",
		"Client certificates add to sign-in and enrollment and replace neither. No revocation list is checked",
		"Saving these settings requires confirmation within 3 minutes.",
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the preview lacks %q", want)
		}
	}
	if w.Code != http.StatusOK || f.system.Request().Serial != 0 || strings.Contains(w.Body.String(), "<legend>Trusted CA Certificate</legend>") ||
		strings.Contains(w.Body.String(), "A tablet without an installed client certificate") {
		t.Errorf("a preview with a pasted certificate: status %d and serial %d, want 200, nothing saved, no saved CA certificate shown and nothing said of the tablets", w.Code, f.system.Request().Serial)
	}
	// Hostnames that stay shared move nobody, and a certificate that a tablet
	// may present shuts none out.
	w = f.request("POST", "/admin/web", session, with("preview", "1"))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Staff sign in again") || strings.Contains(w.Body.String(), "Client certificates add to sign-in") {
		t.Errorf("a preview of shared hostnames without client certificates: status %d, want 200 and nothing about signing in again or about client certificates", w.Code)
	}
	w = f.request("POST", "/admin/web", session, split("preview", "1", "kiosk_clients", "optional", "ca_new", first, "ca_kiosk", "new"))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "A tablet without an installed client certificate") {
		t.Errorf("a preview of optional client certificates for the kiosk: status %d, want 200 and nothing about a tablet without a certificate", w.Code)
	}
	w = f.request("POST", "/admin/web", session, split("preview", "1", "kiosk_clients", "required", "ca_new", first, "ca_kiosk", "new"))
	if !strings.Contains(w.Body.String(), "A tablet without an installed client certificate cannot open the kiosk.") {
		t.Error("a preview that requires client certificates of the kiosk does not say that a tablet without one cannot open the kiosk")
	}

	// Saved, the certificate is trusted where the ticks say and shown by what
	// identifies it.
	w = f.request("POST", "/admin/web", session, split("admin_clients", "required", "ca_new", first, "ca_admin", "new"))
	saved := f.system.Request().Web
	if w.Code != http.StatusOK || !saved.Split || saved.AdminClients != system.ClientsRequired || saved.KioskClients != "" || len(saved.Authorities) != 1 ||
		!saved.Authorities[0].Admin || saved.Authorities[0].Kiosk || saved.Authorities[0].Shared || system.Print(saved.Authorities[0].Certificate) != print {
		t.Fatalf("saving separate hostnames with required client certificates: status %d, saved %+v", w.Code, saved)
	}
	for _, want := range []string{
		"<legend>Trusted CA Certificate</legend>", "<dt>Subject</dt><dd>Example Root</dd>", "<dt>Issuer</dt><dd>Self-signed</dd>", "<dt>Validity Period</dt>",
		`<dt>Fingerprint</dt><dd><code class="print">`, `name="ca_admin" value="` + print + `" checked`, `name="ca_kiosk" value="` + print + `">`,
		`name="ca_remove" value="` + print + `">`, `name="split" checked`, ">visitor.example.com</textarea>", ">kiosk.example.com</textarea>",
		"No longer accepted: ", "select Confirm on this page within 3 minutes",
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the page after saving lacks %q", want)
		}
	}
	if strings.Contains(w.Body.String(), shown) {
		t.Error("the page after saving still holds the pasted text")
	}

	// A second authority overlaps the first for a rotation, and the same one
	// is not kept twice.
	held := func(changes ...string) url.Values {
		return split(append([]string{"admin_clients", "required", "ca_admin", print}, changes...)...)
	}
	if w := f.request("POST", "/admin/web", session, held("ca_new", first, "ca_admin", "new")); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "The CA certificate Example Root is listed already.") || len(f.system.Request().Web.Authorities) != 1 {
		t.Errorf("adding a CA certificate that is trusted already: status %d, want 400 and one authority", w.Code)
	}
	if w := f.request("POST", "/admin/web", session, held("ca_new", second, "ca_admin", "new", "ca_kiosk", "new")); w.Code != http.StatusOK {
		t.Fatalf("adding a second CA certificate: status %d: %s", w.Code, w.Body)
	}
	if saved = f.system.Request().Web; len(saved.Authorities) != 2 || !saved.Authorities[0].Admin || !saved.Authorities[1].Admin || !saved.Authorities[1].Kiosk ||
		system.Print(saved.Authorities[1].Certificate) != other {
		t.Fatalf("after adding a second CA certificate: %+v", saved.Authorities)
	}
	// The last authority that a Required hostname trusts cannot go: not by
	// removal, and not by a tick taken away.
	for _, form := range []url.Values{
		split("admin_clients", "required", "ca_remove", print, "ca_remove", other),
		split("admin_clients", "required", "ca_kiosk", other),
	} {
		if w := f.request("POST", "/admin/web", session, form); w.Code != http.StatusBadRequest || len(f.system.Request().Web.Authorities) != 2 ||
			!strings.Contains(w.Body.String(), "Client certificates for the Administration hostnames require at least one CA certificate that is trusted there.") {
			t.Errorf("taking the last trusted CA certificate from the Administration hostnames: status %d, want 400 and both kept", w.Code)
		}
	}
	// The form that was refused shows the removal still ticked.
	w = f.request("POST", "/admin/web", session, split("admin_clients", "required", "ca_remove", print, "ca_remove", other))
	if !strings.Contains(w.Body.String(), `name="ca_remove" value="`+print+`" checked`) {
		t.Error("the refused form lost the tick that removes a CA certificate")
	}
	// Removing the first leaves the second, which ends the first one's trust.
	w = f.request("POST", "/admin/web", session, split("admin_clients", "required", "ca_remove", print, "ca_admin", other, "ca_kiosk", other))
	if saved = f.system.Request().Web; w.Code != http.StatusOK || len(saved.Authorities) != 1 || system.Print(saved.Authorities[0].Certificate) != other {
		t.Fatalf("removing the first CA certificate: status %d, authorities %+v", w.Code, saved.Authorities)
	}

	// A form of a release before these choices sends none of their fields,
	// and changes none of them.
	serial := f.system.Request().Serial
	older := split()
	for _, field := range []string{"clients", "split", "admin_names", "kiosk_names"} {
		older.Del(field)
	}
	w = f.request("POST", "/admin/web", session, older)
	if got := f.system.Request(); w.Code != http.StatusOK || got.Serial != serial+1 || !got.Web.Split || got.Web.AdminClients != system.ClientsRequired ||
		len(got.Web.Authorities) != 1 || !slices.Equal(got.Web.KioskNames, []string{"kiosk.example.com"}) {
		t.Errorf("a form without the fields of separate hostnames and client certificates: status %d, saved %+v, want them kept", w.Code, got.Web)
	}

	// While the hostnames are separate, the public address stays one of the
	// staff pages', and a tablet is enrolled under the kiosk's hostname.
	w = f.request("POST", "/admin/settings", session, url.Values{"organization": {"Example Aerospace"}, "address": {"https://kiosk.example.com"}, "retention": {"365"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "the public address, https://kiosk.example.com, is not an Administration hostname") ||
		f.settings.Get().Address.Hostname() != "visitor.example.com" {
		t.Errorf("a public address under the kiosk's hostname: status %d, want 400 and the address kept", w.Code)
	}
	active := f.system.Request().Web
	f.rootStatus(system.Status{Web: system.WebState{Active: &active, Pending: &system.Pending{Serial: f.system.Request().Serial, Deadline: f.now.Add(system.ConfirmWithin)}}})
	// Hostnames that are separate already move nobody when saved again, and
	// one more hostname for an audience does.
	again := split("preview", "1", "admin_clients", "required", "ca_admin", other, "ca_kiosk", other)
	if w := f.request("POST", "/admin/web", session, again); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "Staff sign in again") {
		t.Errorf("a preview of the separate hostnames in force: status %d, want 200 and nothing about signing in again", w.Code)
	}
	again.Set("names", "visitor.example.com\nkiosk.example.com\ntablet.example.com")
	again.Set("kiosk_names", "kiosk.example.com\ntablet.example.com")
	if w := f.request("POST", "/admin/web", session, again); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "A tablet that was enrolled under another hostname") {
		t.Errorf("a preview with one more hostname for the kiosk: status %d, want 200 and the note about tablets", w.Code)
	}
	// An address that is no HTTPS origin is refused for that, and none is
	// taken while the hostnames are separate, as at any other time.
	w = f.request("POST", "/admin/settings", session, url.Values{"organization": {"Example Aerospace"}, "address": {"http://kiosk.example.com"}, "retention": {"365"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Public address must be an HTTPS URL without a path") {
		t.Errorf("a public address over HTTP while the hostnames are separate: status %d, want 400 for the form of the address", w.Code)
	}
	w = f.request("POST", "/admin/kiosks", session, url.Values{"site": {"NYC"}, "label": {"Lobby"}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "https://kiosk.example.com") {
		t.Errorf("registering a kiosk while the hostnames are separate: status %d, want 200 and the kiosk's own address", w.Code)
	}

	// The change is confirmed by a browser on the staff pages' hostname, and
	// by no request that names another.
	confirm := url.Values{"serial": {strconv.FormatInt(f.system.Request().Serial, 10)}}
	if w := f.request("POST", "/admin/web/confirm", session, confirm, under("kiosk.example.com")); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "Failed to confirm the change: this page was opened as kiosk.example.com, which is not an Administration hostname.") {
		t.Errorf("confirming under the kiosk's hostname: status %d, want 400", w.Code)
	}
	if w := f.request("POST", "/admin/web/confirm", session, confirm); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully confirmed the change.") {
		t.Errorf("confirming under an Administration hostname: status %d, want 200", w.Code)
	}

	// The defaults end both, and hold no trusted certificate.
	if w := f.request("POST", "/admin/web", session, url.Values{"defaults": {"1"}}); w.Code != http.StatusOK || f.system.Request().Web.Split || len(f.system.Request().Web.Authorities) != 0 {
		t.Errorf("restoring the defaults: status %d, want 200 and neither separate hostnames nor a trusted CA certificate", w.Code)
	}
}

// Before the root job's first answer no choices are in force, and separate
// hostnames are explained like any that are new.
func TestWebServerExplainsSeparateHostnamesBeforeAnyAreInForce(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	form := url.Values{"tls": {"1.3"}, "group": system.Defaults().Web.Groups, "pqc": {"prefer"}, "hsts": {"on"}, "hsts_age": {"63072000"},
		"admin_networks": {""}, "clients": {""}, "restrict": {"on"}, "strict_sni": {"on"}, "names": {"visitor.example.com\nkiosk.example.com"},
		"split": {"on"}, "admin_names": {"visitor.example.com"}, "kiosk_names": {"kiosk.example.com"}, "preview": {"1"}}
	if w := f.request("POST", "/admin/web", session, form); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Staff sign in again under an Administration hostname") {
		t.Errorf("a preview of separate hostnames without choices in force: status %d, want 200 and the note about signing in again", w.Code)
	}
	// Without a public address, none stands in the way of saving.
	if err := f.settings.SaveGeneral(t.Context(), settings.General{Organization: "Example Aerospace"}); err != nil {
		t.Fatal(err)
	}
	form.Del("preview")
	if w := f.request("POST", "/admin/web", session, form); w.Code != http.StatusOK || !f.system.Request().Web.Split {
		t.Errorf("separate hostnames without a public address: status %d, want 200 and the hostnames separate", w.Code)
	}
	if w := f.request("POST", "/admin/settings", session, url.Values{"organization": {"Example Aerospace"}, "address": {""}, "retention": {"365"}}); w.Code != http.StatusOK {
		t.Errorf("no public address while the hostnames are separate: status %d, want 200", w.Code)
	}
}

// A trusted CA certificate that has expired verifies no client, so every
// client of a hostname that requires a certificate is refused. The page says
// so where it opens, in the Verification card, and not only in the section
// of the client certificates, which is out of view then.
func TestExpiredClientCAIsReportedWhereThePageOpens(t *testing.T) {
	t.Parallel()
	f := setup(t)
	text, _ := clientCA(t, f)
	authority, err := certs.ClientAuthority([]byte(text), f.now)
	if err != nil {
		t.Fatal(err)
	}
	trusted := system.Trust(authority)
	trusted.Shared = true
	choices := system.Defaults().Web
	choices.Restrict, choices.Names, choices.StrictSNI = true, []string{"visitor.example.com"}, true
	choices.Clients, choices.Authorities = system.ClientsOptional, []system.Authority{trusted}
	if err := f.system.SaveWeb(choices); err != nil {
		t.Fatal(err)
	}
	const expired = `<p class="problem">Trusted CA certificate Example Root: Expired. No client certificate is verified with it.</p>`
	card := func() string {
		body := f.request("GET", "/admin/web", f.signIn(), nil).Body.String()
		verified, _, _ := strings.Cut(body, `<fieldset class="tabs">`)
		return verified
	}
	if strings.Contains(card(), "Trusted CA certificate Example Root") {
		t.Error("the Verification card reports a trusted CA certificate that is valid")
	}
	f.now = authority.NotAfter.Add(time.Minute)
	if got := card(); !strings.Contains(got, expired) {
		t.Errorf("the page above its tabs lacks %s: %s", expired, got)
	}
}
