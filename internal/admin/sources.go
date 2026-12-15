package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// sourcesPage is the page of the sign-in sources. The two secrets are never
// on it: only whether each is stored.
type sourcesPage struct {
	auth.Settings
	HasSecret   bool
	HasPassword bool
	// Port is the directory's port where it is not the usual one of the
	// chosen connection, and empty where it is.
	Port string
	// Suggest is, for each configured site, the directory group whose people
	// that site's tablet suggests.
	Suggest []siteGroup
	// Redirect is the address to register with Entra ID.
	Redirect string
	// Authorities are the certificates the directory's own is checked
	// against, as they are stored.
	Authorities []trusted
	// Sync is true while Active Directory is on, as stored, and can be read.
	Sync bool
}

// siteGroup is a site and the directory group its tablet's names are read
// from.
type siteGroup struct {
	Site  string
	Group string
}

// trusted is one authority the directory's certificate is held to, and the
// last day of its own validity.
type trusted struct{ Subject, Until string }

func (h *Handler) sourcesData(settings auth.Settings) sourcesPage {
	page := sourcesPage{
		Settings: settings, HasSecret: h.sources.HasSecret(), HasPassword: h.sources.HasPassword(),
		Redirect: h.sources.RedirectURL(), Sync: h.sources.Settings().LDAP.On,
	}
	if _, list, err := certs.Authorities([]byte(settings.LDAP.CA), h.now()); err == nil {
		for _, authority := range list {
			info := certs.Describe(authority, nil)
			page.Authorities = append(page.Authorities, trusted{Subject: info.Subject, Until: info.Until.In(h.settings.Get().Zone()).Format(dateLayout)})
		}
	}
	for _, site := range h.settings.Get().Sites {
		page.Suggest = append(page.Suggest, siteGroup{Site: site.Code, Group: settings.LDAP.Suggest[site.Code]})
	}
	usual := auth.PortLDAPS
	if settings.LDAP.Plain {
		usual = auth.PortLDAP
	}
	if settings.LDAP.Port != usual && settings.LDAP.Port != 0 {
		page.Port = strconv.Itoa(settings.LDAP.Port)
	}
	return page
}

func (h *Handler) sourcesPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, "sources", user, h.sourcesData(h.sources.Settings()))
}

// saveSources stores the page's form, and then tries what was turned on, so
// that the Administrator learns now whether it leads anywhere. A source
// that does not answer is saved all the same: it may be the network that is
// wrong, and the local accounts sign in whatever this page holds.
func (h *Handler) saveSources(w http.ResponseWriter, r *http.Request, user store.User) {
	// The page's other button sends no field of the form, and stores none.
	if r.PostFormValue("action") == "sync" {
		code, said := h.syncDirectory(w, r)
		h.reply(w, r, code, "sources", user, h.sourcesData(h.sources.Settings()), said)
		return
	}
	bePatient(w)
	ctx := r.Context()
	field := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	settings := auth.Settings{
		RequireFactor: field("factor") != "",
		OIDC: auth.OIDC{
			On: field("oidc_on") != "", Issuer: field("oidc_issuer"), ClientID: field("oidc_client"),
			AdminRole: field("oidc_admin"), HostRole: field("oidc_host"),
		},
		LDAP: auth.LDAP{
			On: field("ldap_on") != "", Host: field("ldap_host"), Secondary: field("ldap_secondary"), Plain: field("ldap_security") == "plain",
			CA: field("ldap_ca"), BindDN: field("ldap_bind"), BaseDN: field("ldap_base"),
			AdminGroup: field("ldap_admins"), HostGroup: field("ldap_hosts"),
		},
	}
	// A group for each configured site, and for no other.
	settings.LDAP.Suggest = map[string]string{}
	for _, site := range h.settings.Get().Sites {
		settings.LDAP.Suggest[site.Code] = field("ldap_suggest_" + site.Code)
	}
	// No port is the usual one of the connection; one that is no number is
	// refused as out of range.
	if port := field("ldap_port"); port != "" {
		if settings.LDAP.Port, _ = strconv.Atoi(port); settings.LDAP.Port == 0 {
			settings.LDAP.Port = -1
		}
	}
	web.Note(ctx, slog.String("sources", "save"), slog.Bool("entra_id", settings.OIDC.On),
		slog.Bool("active_directory", settings.LDAP.On), slog.Bool("plain_ldap", settings.LDAP.On && settings.LDAP.Plain),
		slog.Bool("require_factor", settings.RequireFactor))

	err := h.sources.Save(settings, r.PostFormValue("oidc_secret"), r.PostFormValue("ldap_password"))
	if problem, ok := wordsOf[auth.Problem](err); ok {
		web.Note(ctx, slog.String("refused", problem))
		h.reply(w, r, http.StatusBadRequest, "sources", user, h.sourcesData(settings), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}

	// The save tries the sources, and what it learned is part of its answer:
	// a source that did not answer makes the answer a problem, though the
	// settings are stored.
	page := h.sourcesData(h.sources.Settings())
	code, said := http.StatusOK, []string{"Settings saved."}
	if page.OIDC.On {
		if err := h.sources.Reach(ctx); err != nil {
			web.Note(ctx, slog.String("entra_id_error", err.Error()))
			code, said = http.StatusBadGateway, append(said, "Entra ID did not respond at that issuer. Microsoft sign-in is unavailable.")
		} else {
			said = append(said, "Connected to Entra ID.")
		}
	}
	found, answered := h.directorySaid(ctx)
	if !answered {
		code = http.StatusBadGateway
	}
	h.reply(w, r, code, "sources", user, page, strings.Join(append(said, found...), " "))
}

// directorySaid reads Active Directory now, as the day's read does, and
// says what the read found in words for a page. Its second answer is
// whether the directory answered.
func (h *Handler) directorySaid(ctx context.Context) ([]string, bool) {
	l := h.sources.Settings().LDAP
	read, err := h.ReadDirectory(ctx)
	var said []string
	if err != nil {
		web.Note(ctx, slog.String("directory_error", err.Error()))
	}
	switch {
	case err != nil && len(read.Silent) == 0:
		said = append(said, directoryWords(err))
	case l.On && l.HostGroup != "":
		said = append(said, fmt.Sprintf("Connected to Active Directory. Found under the search base: Administrators %d, Hosts %d.", read.Administrators, read.Hosts))
	case l.On:
		said = append(said, fmt.Sprintf("Connected to Active Directory. Found under the search base: Administrators %d.", read.Administrators))
	}
	if read.Joined > 0 {
		web.Note(ctx, slog.Int("joined_users", read.Joined))
		said = append(said, fmt.Sprintf("Joined with the account the same person has from Entra ID: %d.", read.Joined))
	}
	if len(read.Suggested) > 0 {
		groups := make([]string, len(read.Suggested))
		for i, site := range read.Suggested {
			groups[i] = fmt.Sprintf("%s %d", site.Site, site.People)
		}
		said = append(said, "Members of the suggestion groups: "+strings.Join(groups, ", ")+".")
	}
	for _, server := range slices.Sorted(maps.Keys(read.Silent)) {
		said = append(said, "The server "+server+" did not answer: "+whyNot(read.Silent[server]))
	}
	return said, err == nil
}

// syncDirectory is the Sync Active Directory button of the Users and the
// Sign-in page: the day's read, now, and what it found. Each page answers
// with itself.
func (h *Handler) syncDirectory(w http.ResponseWriter, r *http.Request) (int, string) {
	if !h.sources.Settings().LDAP.On {
		return http.StatusConflict, "Active Directory sign-in is off."
	}
	bePatient(w)
	web.Note(r.Context(), slog.String("sources", "sync"))
	said, answered := h.directorySaid(r.Context())
	if !answered {
		return http.StatusBadGateway, strings.Join(said, " ")
	}
	return http.StatusOK, strings.Join(said, " ")
}

// directoryWords says what was wrong with a read of the directory, in
// words for the page. What the directory itself said is in the log.
func directoryWords(err error) string {
	if errors.Is(err, auth.ErrTooMany) {
		return fmt.Sprintf("Connected to Active Directory, but a group has more than %d members. Its previous list is kept.", auth.MaxPeople)
	}
	return "Active Directory sign-in is unavailable: " + whyNot(err)
}

// whyNot says why the directory, or one server of it, did not answer.
func whyNot(err error) string {
	switch {
	case errors.Is(err, auth.ErrReader):
		return "it rejected the reading account's name or password."
	case errors.Is(err, auth.ErrCertificate):
		return "its certificate is not signed by the pasted authority or is for another server name."
	}
	return "it could not be reached or refused the search."
}

// Directory is what a read of Active Directory found.
type Directory struct {
	// Administrators and Hosts are how many people the two groups gave each
	// role. Someone in both is an Administrator and counts as one.
	Administrators, Hosts int
	// Joined is how many rows went because the read showed each to be a
	// person the record already had under another source.
	Joined int
	// Silent is, by its name, why a server of the directory did not answer
	// while the other did and the read was made.
	Silent map[string]error
	// Suggested is, for each site whose group was read, how many people a
	// tablet there suggests from it.
	Suggested []SitePeople
}

// SitePeople is a site and how many people its group has.
type SitePeople struct {
	Site   string
	People int
}

// named holds a name a sign-in source gave to the rule of every line a
// person types here, and to a name's length. A directory's names were typed
// by somebody too: a tablet suggests them, and a check-in refuses a host's
// name that breaks the rule. One that cannot be shown gives way to other.
func named(name, other string) string {
	name, ok := visit.Line(name)
	if !ok || name == "" {
		return other
	}
	if runes := []rune(name); len(runes) > visit.MaxName {
		name = strings.TrimSpace(string(runes[:visit.MaxName]))
	}
	return name
}

// A security identifier in its text form.
var securityIdentifier = regexp.MustCompile(`^S-1(-[0-9]{1,20}){2,16}$`)

// known is what a source said of a person, as the record keeps it: both
// names held to the rule of a typed line, and the two values that tie a
// person's directories together taken whole or not at all, since a value
// that was cut would be somebody else's.
func known(p auth.Person, role string) store.Listed {
	listed := store.Listed{Name: named(p.Name, p.Subject), SignIn: named(p.SignIn, ""), Role: role}
	if upn, ok := visit.Line(p.UPN); ok && len(upn) <= 254 {
		listed.UPN = upn
	}
	if securityIdentifier.MatchString(p.SID) {
		listed.SID = p.SID
	}
	return listed
}

// ReadDirectory brings what the record knows of Active Directory up to
// date. The people of the two groups become users before they first sign
// in, so that the Users page shows who can and an Administrator can give a
// Host its sites, and the people of each site's suggestion group become the
// names that site's tablet suggests. The scheduler runs it once a day and
// the sources page after every save. A read that fails leaves what the last
// one found and raises the alert; a site without a group, or a directory
// that is turned off, leaves that site with its Hosts' names alone.
func (h *Handler) ReadDirectory(ctx context.Context) (Directory, error) {
	l := h.sources.Settings().LDAP
	var found Directory
	listed := map[string]store.Listed{}
	var err error
	if l.On {
		// The Hosts first: someone in both groups is an Administrator.
		for _, of := range []struct{ group, role string }{{l.HostGroup, store.RoleHost}, {l.AdminGroup, store.RoleAdministrator}} {
			var people []auth.Person
			if of.group == "" {
				continue
			}
			if people, err = h.sources.Members(ctx, of.group); err != nil {
				break
			}
			for _, person := range people {
				listed[person.Subject] = known(person, of.role)
			}
		}
		if err == nil {
			found.Joined, err = h.store.KnowSourceUsers(ctx, store.SourceLDAP, listed, h.now())
		}
	}
	for _, person := range listed {
		if person.Role == store.RoleAdministrator {
			found.Administrators++
		} else {
			found.Hosts++
		}
	}

	// A directory that did not answer is not asked once more for every site.
	if err != nil {
		h.alerts.Set(web.DirectoryFailed, true)
		return found, err
	}
	var errs []error
	// Sites often name one group: each group is asked once in a read.
	asked := map[string][]string{}
	for _, site := range h.settings.Get().Sites {
		var names []string
		if group := l.Suggest[site.Code]; l.On && group != "" {
			if _, known := asked[group]; !known {
				people, err := h.sources.Members(ctx, group)
				if err != nil {
					errs = append(errs, fmt.Errorf("the names for %s: %w", site.Code, err))
					// A directory that stopped answering, or a read that was told
					// to stop, is not waited for once more for every site.
					if errors.Is(err, auth.ErrUnavailable) || ctx.Err() != nil {
						break
					}
					continue
				}
				list := make([]string, 0, len(people))
				for _, person := range people {
					if name := named(person.Name, ""); name != "" {
						list = append(list, name)
					}
				}
				asked[group] = list
			}
			names = asked[group]
			found.Suggested = append(found.Suggested, SitePeople{Site: site.Code, People: len(names)})
		}
		errs = append(errs, h.store.SetDirectoryPeople(ctx, site.Code, names))
	}
	err = errors.Join(errs...)
	// A read is answered while either of two servers is there. Each is asked
	// by itself as well, so that the one that is gone is an error of the
	// read, and the alert, before the day the other goes too.
	if err == nil && l.On && l.Secondary != "" {
		found.Silent = h.sources.Silent(ctx)
		for _, server := range slices.Sorted(maps.Keys(found.Silent)) {
			err = errors.Join(err, fmt.Errorf("the server %s: %w", server, found.Silent[server]))
		}
	}
	h.alerts.Set(web.DirectoryFailed, err != nil)
	return found, err
}
