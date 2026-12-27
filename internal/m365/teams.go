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

// A Teams notification is an activity feed entry from a Teams app installed
// for the user. The installation builds that app's package; it names the
// registration and requests one resource-specific permission, granted by
// installing the app, never by Entra ID, so no token lists it.

// TeamsActivitySend is the Graph permission to notify every user in a
// tenant. A registration set up as the guide describes lacks it: the app's
// own permission covers the users it is installed for.
const TeamsActivitySend = "TeamsActivity.Send"

// teamsRight is the app's one resource-specific permission, per user.
const teamsRight = "TeamsActivity.Send.User"

// The activity types the app declares.
const (
	GuestScheduled = "guestScheduled"
	GuestArrived   = "guestArrived"
	TeamsTest      = "testNotification"
)

// activities lists each activity type, its description (shown in the user's
// Teams settings) and its template, which names values in braces.
var activities = []struct {
	Kind        string `json:"type"`
	Description string `json:"description"`
	Template    string `json:"templateText"`
}{
	{GuestScheduled, "Guest scheduled", "{guest} is scheduled to visit you on {day}"},
	{GuestArrived, "Guest arrived", "{guest} has arrived"},
	{TeamsTest, "Test notification", "Test notification from {organization}"},
}

// teamsVersion is the package version. Teams accepts an update only with a
// higher version, so raise it whenever the package changes.
const teamsVersion = "1.0.0"

// teamsAccent is the background color behind the color icon.
const teamsAccent = "#15364F"

// The icons Teams requires: a color icon of 192x192 pixels, and a white
// outline icon on a transparent background of 32x32 pixels.
var (
	//go:embed teams/color.png
	teamsColor []byte
	//go:embed teams/outline.png
	teamsOutline []byte
)

var placeholder = regexp.MustCompile(`\{(\w+)\}`)

// Activity is one Teams notification to a user.
type Activity struct {
	// Kind is one of the activity types the app declares. Values holds the
	// template parameters, by name.
	Kind   string
	Values map[string]string
	// Topic is the subject of the notification, which Teams shows with it.
	// Preview is a one-line summary of what happened.
	Topic, Preview string
}

// Notify sends a Teams notification to a user identified by object ID or
// user principal name.
func (s *Service) Notify(ctx context.Context, person string, a Activity) error {
	err := s.notify(ctx, person, a)
	_, unconfirmed := errors.AsType[*Unconfirmed](err)
	s.Row.Note(ctx, err, Unreached(err), unconfirmed)
	return err
}

// Unreached reports whether Teams rejected a notification for its user alone:
// 403, as the app is not installed for them, or 404, for an unknown user.
func Unreached(err error) bool {
	refused, is := errors.AsType[*Refused](err)
	return is && !refused.Registration && (refused.Status == http.StatusForbidden || refused.Status == http.StatusNotFound)
}

func (s *Service) notify(ctx context.Context, person string, a Activity) error {
	if person == "" || strings.ContainsAny(person, "/\\") {
		return &Refused{Status: http.StatusBadRequest, Code: "not_a_person", Detail: "a person is named by their object ID or their user principal name"}
	}
	s.mu.Lock()
	settings := s.settings
	s.mu.Unlock()
	// The notification links into Teams, so it needs the cloud's Teams
	// endpoint. HasTeams is false then; this catches a save in between.
	teams := settings.teams()
	if teams == "" {
		return ErrNotSetUp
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
	// A text topic requires a link into Teams, and the app is the only
	// thing to link to.
	text, err := json.Marshal(map[string]any{
		"topic":              map[string]string{"source": "text", "value": a.Topic, "webUrl": teams + "/l/app/" + settings.ClientID},
		"activityType":       a.Kind,
		"previewText":        map[string]string{"content": a.Preview},
		"templateParameters": values,
	})
	if err != nil {
		return err
	}
	return s.graph(ctx, http.MethodPost, "/users/"+url.PathEscape(person)+"/teamwork/sendActivityNotification", message{"application/json", text}, nil)
}

// TeamsApp returns the zip package (manifest and two icons) to upload to the
// tenant's Teams, named name and published under organization. site is the
// https URL for the three links a manifest must contain. The package is the
// same on every build for a given registration.
func (s *Service) TeamsApp(name, organization, site string) ([]byte, error) {
	s.mu.Lock()
	client := s.settings.ClientID
	s.mu.Unlock()
	if client == "" {
		return nil, ErrNotSetUp
	}
	// Teams accepts a developer name of at most 32 characters.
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
		// The app ID is the registration's ID: one app per registration.
		Version: teamsVersion, ID: client,
		Name: words{name, name + " visitor notifications"},
		Description: words{
			"Notifies you when a guest is scheduled to visit you and when the guest arrives.",
			"Your organization's visitor management system sends a notification when a guest is registered to visit you and again when the guest checks in. The app has no access to your data and sends no other notifications.",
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
