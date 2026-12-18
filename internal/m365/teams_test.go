package m365

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"image/png"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/web"
)

// A user for whom the app is installed is notified in Teams, identified by
// object ID or user principal name, with an activity type the app declares.
// The token lists no permission for it.
func TestNotifySendsTeamsActivityToInstalledUser(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := setup(t, true)
	f.provider.Permissions = nil
	ada, bob := oidctest.Person("ada@example.com", "Ada Lovelace"), oidctest.Person("bob@example.com", "Bob Typed")
	f.provider.Groups = map[string][]oidctest.Member{"0f0f0f0f-0000-4000-8000-000000000001": {ada, bob}}
	f.provider.Installed = map[string]bool{"ada@example.com": true}
	arrived := Activity{Kind: GuestArrived, Values: map[string]string{"guest": "Grace Hopper"}, Topic: "Head Office", Preview: "Grace Hopper of Acme checked in at Head Office at 10:10 AM."}

	for _, name := range []string{ada.ID, "Ada@Example.com"} {
		if err := f.service.Notify(ctx, name, arrived); err != nil {
			t.Fatalf("Notify for the user %s: %v", name, err)
		}
	}
	told := f.provider.Activities()
	if len(told) != 2 {
		t.Fatalf("notifications Teams received: %+v, want 2", told)
	}
	if got := told[0]; got.Person != "ada@example.com" || got.Kind != GuestArrived || len(got.Values) != 1 || got.Values["guest"] != "Grace Hopper" ||
		got.Topic != "Head Office" || got.Preview != arrived.Preview || got.Link != f.provider.Teams()+"/l/app/"+client {
		t.Errorf("the first notification Teams received: %+v, want the GuestArrived activity as sent, for ada@example.com, with a link to the app", got)
	}
	scheduled := Activity{Kind: GuestScheduled, Values: map[string]string{"guest": "Grace Hopper", "day": "Friday, December 11, 2026", "more": "is left out"}, Topic: "Head Office", Preview: "Hal Host registered Grace Hopper."}
	if err := f.service.Notify(ctx, ada.UPN, scheduled); err != nil {
		t.Fatal(err)
	}
	if got := f.provider.Activities()[2]; got.Kind != GuestScheduled || len(got.Values) != 2 || got.Values["day"] != "Friday, December 11, 2026" {
		t.Errorf("the GuestScheduled notification Teams received: %+v, want exactly the two values guest and day", got)
	}

	// A user the app is not installed for and a user unknown to Teams are
	// rejected with distinct errors.
	if err := f.service.Notify(ctx, bob.UPN, arrived); refused(err) != "Forbidden" {
		t.Errorf("Notify for a user the app is not installed for: error %v, want Forbidden", err)
	}
	if r, ok := errors.AsType[*Refused](f.service.Notify(ctx, "nobody@example.com", arrived)); !ok || r.Status != 404 {
		t.Errorf("Notify for a user unknown to Teams: rejection %+v, want status 404", r)
	}
	// With the tenant-wide Graph permission, which the guide does not
	// grant, the same user is notified.
	f.provider.Permissions = []string{TeamsActivitySend}
	if err := f.service.Notify(ctx, bob.UPN, arrived); err != nil {
		t.Errorf("Notify with the tenant-wide permission, for a user the app is not installed for: %v", err)
	}

	// An invalid notification is rejected without a request to Teams.
	asked := f.provider.Asked("teams")
	for word, wrong := range map[string]func(a *Activity, person *string){
		"not_a_person":       func(_ *Activity, person *string) { *person = "" },
		"not_a_person ":      func(_ *Activity, person *string) { *person = "ada@example.com/messages" },
		"not_a_notification": func(a *Activity, _ *string) { a.Kind = "systemDefault" },
		"no_value":           func(a *Activity, _ *string) { a.Values = nil },
	} {
		a, person := arrived, ada.UPN
		wrong(&a, &person)
		if err := f.service.Notify(ctx, person, a); refused(err) != strings.TrimSpace(word) {
			t.Errorf("Notify with an invalid notification, want the rejection %s: error %v", word, err)
		}
	}
	for _, a := range []Activity{{Kind: GuestArrived, Values: arrived.Values, Preview: "No topic."}, {Kind: GuestArrived, Values: arrived.Values, Topic: "No preview"}} {
		if err := f.service.Notify(ctx, ada.UPN, a); refused(err) != "not_a_notification" {
			t.Errorf("Notify with %+v: error %v, want not_a_notification", a, err)
		}
	}
	if f.provider.Asked("teams") != asked {
		t.Errorf("the invalid notifications sent %d requests to Teams, want 0", f.provider.Asked("teams")-asked)
	}

	// A cloud entered without a Teams endpoint notifies nobody.
	settings := f.service.Settings()
	settings.Teams = ""
	if err := f.service.Save(settings); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Notify(ctx, ada.UPN, arrived); !errors.Is(err, ErrNotSetUp) || f.service.HasTeams() || f.provider.Asked("teams") != asked {
		t.Errorf("Notify without a Teams endpoint: error %v, HasTeams %v, requests sent to Teams %d; want ErrNotSetUp, false and 0", err, f.service.HasTeams(), f.provider.Asked("teams")-asked)
	}
	settings.Teams = "teams.example.com"
	if problem, ok := errors.AsType[web.Problem](f.service.Save(settings)); !ok || !strings.Contains(string(problem), "Teams endpoint must be an https:// URL") {
		t.Errorf("saving a Teams endpoint without https://: problem %v, want \"Teams endpoint must be an https:// URL\"", problem)
	}
	// The known clouds use their own Teams endpoints.
	for cloud, teams := range map[string]string{Commercial: "https://teams.microsoft.com", GCCHigh: "https://gov.teams.microsoft.us"} {
		if got := (Settings{Cloud: cloud, Teams: "https://teams.example.com"}).tidy().teams(); got != teams {
			t.Errorf("the Teams endpoint of the cloud %s is %q, want the cloud's own endpoint", cloud, got)
		}
	}
}

// The Teams app is a package Teams accepts: a manifest that names the
// registration, requests the single permission and declares every activity
// type that is sent, and the two icons in the sizes Teams requires.
func TestTeamsAppPackageManifestAndIcons(t *testing.T) {
	t.Parallel()
	f := setup(t, true)
	file, err := f.service.TeamsApp("Belvedere", "An Organization With A Name Far Longer Than Teams Takes", "https://visitors.example.com")
	if err != nil {
		t.Fatal(err)
	}
	again, err := f.service.TeamsApp("Belvedere", "An Organization With A Name Far Longer Than Teams Takes", "https://visitors.example.com")
	if err != nil || !bytes.Equal(file, again) {
		t.Errorf("building the package a second time gave a different file, or failed: error %v", err)
	}
	pack, err := zip.NewReader(bytes.NewReader(file), int64(len(file)))
	if err != nil {
		t.Fatal(err)
	}
	parts := map[string][]byte{}
	for _, part := range pack.File {
		r, err := part.Open()
		if err != nil {
			t.Fatal(err)
		}
		if parts[part.Name], err = io.ReadAll(r); err != nil {
			t.Fatal(err)
		}
		r.Close()
	}
	if len(parts) != 3 {
		t.Fatalf("files in the package: %d, want 3", len(parts))
	}
	var manifest struct {
		Version, ID string
		Manifest    string `json:"manifestVersion"`
		Developer   struct {
			Name                                  string
			WebsiteURL, PrivacyURL, TermsOfUseURL string
		}
		Name, Description struct{ Short, Full string }
		Icons             struct{ Color, Outline string }
		AccentColor       string
		Scope             string                        `json:"defaultInstallScope"`
		Entra             struct{ ID, Resource string } `json:"webApplicationInfo"`
		Authorization     struct {
			Permissions struct {
				ResourceSpecific []struct{ Name, Type string }
			}
		}
		Activities struct {
			ActivityTypes []struct{ Type, Description, TemplateText string }
		}
		ValidDomains []string
	}
	if err := json.Unmarshal(parts["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.ID != client || manifest.Entra.ID != client || manifest.Entra.Resource != "api://"+client || manifest.Version != teamsVersion || manifest.Manifest != "1.16" {
		t.Errorf("the manifest: webApplicationInfo %+v, version %s, manifestVersion %s; want the client ID as id and in the resource, the current app version, and manifestVersion 1.16", manifest.Entra, manifest.Version, manifest.Manifest)
	}
	if rights := manifest.Authorization.Permissions.ResourceSpecific; len(rights) != 1 || rights[0].Name != "TeamsActivity.Send.User" || rights[0].Type != "Application" {
		t.Errorf("resource-specific permissions in the manifest: %+v, want only TeamsActivity.Send.User of type Application", rights)
	}
	if d := manifest.Developer; len(d.Name) > 32 || !strings.HasPrefix(d.Name, "An Organization With A Name Far") || d.WebsiteURL != "https://visitors.example.com" || d.PrivacyURL != d.WebsiteURL || d.TermsOfUseURL != d.WebsiteURL {
		t.Errorf("the manifest's developer: %+v, want the name truncated to at most 32 characters and all three URLs https://visitors.example.com", d)
	}
	if manifest.Name.Short != "Belvedere" || len(manifest.Name.Short) > 30 || len(manifest.Description.Short) > 80 || manifest.Description.Full == "" || manifest.Scope != "personal" ||
		manifest.AccentColor != teamsAccent || manifest.ValidDomains == nil {
		t.Errorf("the manifest's name %+v or description %+v is wrong or too long, or its install scope, accent color or valid domains are wrong", manifest.Name, manifest.Description)
	}
	// Every activity type that is sent is declared, with a template whose
	// values a notification of that type supplies. No type reserved by
	// Teams is declared.
	var kinds []string
	for _, kind := range manifest.Activities.ActivityTypes {
		kinds = append(kinds, kind.Type)
		if kind.Description == "" || kind.TemplateText == "" || kind.Type == "systemDefault" || strings.Contains(kind.TemplateText, "{actor}") {
			t.Errorf("declared activity type %+v: want a description, a template without {actor}, and a type other than systemDefault", kind)
		}
	}
	if !slices.Equal(kinds, []string{GuestScheduled, GuestArrived, TeamsTest}) {
		t.Errorf("declared activity types: %v, want GuestScheduled, GuestArrived and TeamsTest, in that order", kinds)
	}
	// The manifest has only its own keys: no bot, no tab, no domain.
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(parts["manifest.json"], &keys); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"bots", "staticTabs", "configurableTabs", "composeExtensions", "permissions", "devicePermissions"} {
		if _, has := keys[key]; has {
			t.Errorf("the manifest has the key %s, which the app must not declare", key)
		}
	}

	// The icons: a fully opaque 192x192 color icon, and a 32x32 white
	// outline on a transparent background.
	for name, side := range map[string]int{manifest.Icons.Color: 192, manifest.Icons.Outline: 32} {
		picture, err := png.Decode(bytes.NewReader(parts[name]))
		if err != nil {
			t.Fatalf("decoding the icon %s as PNG: %v", name, err)
		}
		if size := picture.Bounds().Size(); size.X != side || size.Y != side {
			t.Errorf("the icon %s has the size %v, want 192x192 for the color icon and 32x32 for the outline", name, size)
		}
		clear, white := 0, true
		for y := range side {
			for x := range side {
				r, g, b, a := picture.At(x, y).RGBA()
				if a == 0 {
					clear++
				} else if r != a || g != a || b != a {
					white = false
				}
			}
		}
		if outline := side == 32; outline && (!white || clear == 0 || clear == side*side) || !outline && clear != 0 {
			t.Errorf("the icon %s: %d transparent pixels, all other pixels white %v; want a fully opaque color icon, and an outline that is white on a transparent background", name, clear, white)
		}
	}

	// The app requires a client ID but not a certificate. Without a
	// registration there is no app.
	if _, err := setup(t, false).service.TeamsApp("Belvedere", "An Organization", "https://visitors.example.com"); err != nil {
		t.Errorf("TeamsApp for a registration without a certificate: error %v, want none", err)
	}
	empty := setup(t, false)
	if err := empty.service.Save(Settings{Cloud: Commercial}); err != nil {
		t.Fatal(err)
	}
	if _, err := empty.service.TeamsApp("Belvedere", "An Organization", "https://visitors.example.com"); !errors.Is(err, ErrNotSetUp) {
		t.Errorf("TeamsApp without a registration: error %v, want ErrNotSetUp", err)
	}
	// Without an organization name, the app is published under the
	// product name.
	if file, err = f.service.TeamsApp("Belvedere", "", "https://visitors.example.com"); err != nil || !bytes.Contains(file, []byte("manifest.json")) {
		t.Errorf("TeamsApp without an organization name: error %v, want a package that contains manifest.json", err)
	}

	// Teams takes a developer name of at most 32 characters. A name of 32
	// characters is kept whole, whatever its length in bytes, and a longer
	// one is cut to its first 32.
	const exact = "Thirty-Two Characters Of Company"
	accented := strings.Repeat(string(rune(0xE9)), 32) // e with an acute accent, two bytes each
	for _, name := range [][2]string{{exact, exact}, {exact + "s", exact}, {accented, accented}, {accented + "s", accented}} {
		file, err := f.service.TeamsApp("Belvedere", name[0], "https://visitors.example.com")
		if err != nil {
			t.Fatal(err)
		}
		if got := developer(t, file); got != name[1] {
			t.Errorf("the developer name in the package for the organization %q: %q, want %q", name[0], got, name[1])
		}
	}
}

// developer returns the developer name in the manifest of a Teams app
// package.
func developer(t *testing.T, file []byte) string {
	t.Helper()
	pack, err := zip.NewReader(bytes.NewReader(file), int64(len(file)))
	if err != nil {
		t.Fatal(err)
	}
	part, err := pack.Open("manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	defer part.Close()
	var manifest struct {
		Developer struct{ Name string }
	}
	if err := json.NewDecoder(part).Decode(&manifest); err != nil {
		t.Fatal(err)
	}
	return manifest.Developer.Name
}
