package m365

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed" // the two icons of the Teams app
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// What a person is told in Teams is a notification of an app that is
// installed for them: a line under the Activity bell, with a banner. The
// installation hands out that app as a package for the tenant's Teams,
// which names the registration and asks for one right, to notify the people
// it is installed for. Installing it is what gives the right: Entra ID
// grants nothing for it, and no token names it.

// TeamsActivitySend is the permission of Microsoft Graph to notify
// everyone in a tenant's Teams. A registration that follows the guide does
// not hold it: the app's own right reaches the people it is installed for.
const TeamsActivitySend = "TeamsActivity.Send"

// teamsRight is the one right the app asks for, of whoever it is installed
// for.
const teamsRight = "TeamsActivity.Send.User"

// The kinds of notification the app declares.
const (
	GuestScheduled = "guestScheduled"
	GuestArrived   = "guestArrived"
	TeamsTest      = "testNotification"
)

// activities are the kinds with what Teams calls each in a person's
// settings and the words it writes one in. A value stands in a template by
// its name in braces.
var activities = []struct {
	Kind        string `json:"type"`
	Description string `json:"description"`
	Template    string `json:"templateText"`
}{
	{GuestScheduled, "A guest is scheduled for you", "{guest} is scheduled to visit you on {day}"},
	{GuestArrived, "Your guest has arrived", "{guest} has arrived"},
	{TeamsTest, "A test notification", "Notifications from {organization} reach you here"},
}

// teamsVersion is the version of the package. Teams takes a package as an
// update of the one it has only where this is higher, so it rises whenever
// what the package says changes.
const teamsVersion = "1.0.0"

// teamsAccent is the ground the color icon stands on.
const teamsAccent = "#15364F"

// The icons Teams asks for: one in color, 192 pixels a side, and one that
// is white on nothing, 32 pixels a side.
var (
	//go:embed teams/color.png
	teamsColor []byte
	//go:embed teams/outline.png
	teamsOutline []byte
)

// ErrNoTeams: the cloud was entered by its addresses, and Teams' is not
// among them.
var ErrNoTeams = errors.New("the cloud's Teams address is not entered")

var placeholder = regexp.MustCompile(`\{(\w+)\}`)

// Activity is one notification in a person's Teams.
type Activity struct {
	// Kind is one of the kinds the app declares, and Values what stands in
	// its words, by name.
	Kind   string
	Values map[string]string
	// Topic is what the notification is about, which Teams shows beside it,
	// and Preview a line of what happened.
	Topic, Preview string
}

// Notify puts a notification into the Teams of a person, who is named by
// their object ID or their user principal name. Teams refuses it for a
// person the app is not installed for (403) and for one it does not know
// (404).
func (s *Service) Notify(ctx context.Context, person string, a Activity) error {
	if person == "" || strings.ContainsAny(person, "/\\") {
		return &Refused{Status: http.StatusBadRequest, Code: "not_a_person", Detail: "a person is named by their object ID or their user principal name"}
	}
	s.mu.Lock()
	settings := s.settings
	s.mu.Unlock()
	teams := settings.teams()
	if settings.entered() && teams == "" {
		return ErrNoTeams
	}
	type pair struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	var values []pair
	declared := false
	for _, kind := range activities {
		if kind.Kind != a.Kind {
			continue
		}
		declared = true
		for _, name := range placeholder.FindAllStringSubmatch(kind.Template, -1) {
			value := a.Values[name[1]]
			if value == "" {
				return &Refused{Status: http.StatusBadRequest, Code: "no_value", Detail: "a notification lacks its " + name[1]}
			}
			values = append(values, pair{name[1], value})
		}
	}
	if !declared || a.Topic == "" || a.Preview == "" {
		return &Refused{Status: http.StatusBadRequest, Code: "not_a_notification", Detail: "a notification has a declared kind, a topic and a preview"}
	}
	// A topic in words needs a link into Teams, and the app is what there is
	// to link to.
	body := map[string]any{
		"topic":              map[string]string{"source": "text", "value": a.Topic, "webUrl": teams + "/l/app/" + settings.ClientID},
		"activityType":       a.Kind,
		"previewText":        map[string]string{"content": a.Preview},
		"templateParameters": values,
	}
	return s.graph(ctx, http.MethodPost, "/users/"+url.PathEscape(person)+"/teamwork/sendActivityNotification", body, nil)
}

// TeamsApp returns the package to upload to the tenant's Teams: the
// manifest and the two icons, zipped. The app has the name given, which is
// the product's, and is published in the organization's; site is an https
// address for the three links a manifest has to carry. The package of a registration is
// the same whenever it is made.
func (s *Service) TeamsApp(name, organization, site string) ([]byte, error) {
	s.mu.Lock()
	client := s.settings.ClientID
	s.mu.Unlock()
	if client == "" {
		return nil, ErrNotSetUp
	}
	// Teams takes a developer's name of 32 characters.
	if letters := []rune(organization); len(letters) > 32 {
		organization = strings.TrimSpace(string(letters[:32]))
	}
	if organization == "" {
		organization = name
	}
	type words struct {
		Short string `json:"short"`
		Full  string `json:"full"`
	}
	type right struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	manifest := struct {
		Schema    string `json:"$schema"`
		Manifest  string `json:"manifestVersion"`
		Version   string `json:"version"`
		ID        string `json:"id"`
		Developer struct {
			Name    string `json:"name"`
			Website string `json:"websiteUrl"`
			Privacy string `json:"privacyUrl"`
			Terms   string `json:"termsOfUseUrl"`
		} `json:"developer"`
		Name        words `json:"name"`
		Description words `json:"description"`
		Icons       struct {
			Color   string `json:"color"`
			Outline string `json:"outline"`
		} `json:"icons"`
		Accent string `json:"accentColor"`
		Scope  string `json:"defaultInstallScope"`
		Entra  struct {
			ID       string `json:"id"`
			Resource string `json:"resource"`
		} `json:"webApplicationInfo"`
		Authorization struct {
			Permissions struct {
				Specific []right `json:"resourceSpecific"`
			} `json:"permissions"`
		} `json:"authorization"`
		Activities struct {
			Types any `json:"activityTypes"`
		} `json:"activities"`
		Domains []string `json:"validDomains"`
	}{
		Schema: "https://developer.microsoft.com/json-schemas/teams/v1.16/MicrosoftTeams.schema.json", Manifest: "1.16",
		// The app's own ID is the registration's: one app for one registration.
		Version: teamsVersion, ID: client,
		Name: words{name, name + " visitor notifications"},
		Description: words{
			"Tells you when a guest is scheduled for you and when your guest arrives.",
			"The visitor kiosk of your organization tells you here when somebody registers a guest for you, and again when your guest checks in at the lobby. It reads nothing of yours and sends nothing else.",
		},
		Accent: teamsAccent, Scope: "personal", Domains: []string{},
	}
	manifest.Developer.Name = organization
	manifest.Developer.Website, manifest.Developer.Privacy, manifest.Developer.Terms = site, site, site
	manifest.Icons.Color, manifest.Icons.Outline = "color.png", "outline.png"
	manifest.Entra.ID, manifest.Entra.Resource = client, "api://"+client
	manifest.Authorization.Permissions.Specific = []right{{teamsRight, "Application"}}
	manifest.Activities.Types = activities
	text, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	var file bytes.Buffer
	pack := zip.NewWriter(&file)
	for _, part := range []struct {
		name string
		body []byte
	}{{"manifest.json", text}, {"color.png", teamsColor}, {"outline.png", teamsOutline}} {
		w, err := pack.Create(part.name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(part.body); err != nil {
			return nil, err
		}
	}
	if err := pack.Close(); err != nil {
		return nil, err
	}
	return file.Bytes(), nil
}
