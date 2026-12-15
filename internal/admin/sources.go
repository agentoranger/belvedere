package admin

import (
	"cmp"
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
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// sourcesPage is the page of the sign-in sources. The directory account's
// password is never on it: only whether one is stored.
type sourcesPage struct {
	auth.Settings
	HasPassword bool
	// Port is the directory's port where it is not the usual one of the
	// chosen connection, and empty where it is.
	Port string
	// Suggest is, for each configured site, the groups whose people that
	// site's tablet suggests.
	Suggest []siteGroup
	// Registered is true while there is a registration with Microsoft 365
	// for Entra ID to be reached through, and Returns while there is a
	// public address for Entra ID to send a sign-in back to.
	Registered, Returns bool
	// Authorities are the certificates the directory's own is checked
	// against, as they are stored.
	Authorities []trusted
	// Sync is true while a directory is on, as stored, and can be read.
	Sync bool
}

// siteGroup is a site and the two groups its tablet's names are read from:
// Entra ID's by its object ID, and Active Directory's by its distinguished
// name.
type siteGroup struct {
	Site  string
	Entra string
	Group string
}

// trusted is one authority the directory's certificate is held to, and the
// last day of its own validity.
type trusted struct{ Subject, Until string }

func (h *Handler) sourcesData(settings auth.Settings) sourcesPage {
	page := sourcesPage{
		Settings: settings, HasPassword: h.sources.HasPassword(),
		Registered: h.sources.Registered(), Returns: h.sources.RedirectURL() != "", Sync: len(h.directories()) > 0,
	}
	if _, list, err := certs.Authorities([]byte(settings.LDAP.CA), h.now()); err == nil {
		for _, authority := range list {
			info := certs.Describe(authority, nil)
			page.Authorities = append(page.Authorities, trusted{Subject: info.Subject, Until: info.Until.In(h.settings.Get().Zone()).Format(dateLayout)})
		}
	}
	for _, site := range h.settings.Get().Sites {
		page.Suggest = append(page.Suggest, siteGroup{Site: site.Code, Entra: settings.OIDC.Suggest[site.Code], Group: settings.LDAP.Suggest[site.Code]})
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
		OIDC:          auth.OIDC{On: field("oidc_on") != "", AdminGroup: field("oidc_admins"), HostGroup: field("oidc_hosts")},
		LDAP: auth.LDAP{
			On: field("ldap_on") != "", Host: field("ldap_host"), Secondary: field("ldap_secondary"), Plain: field("ldap_security") == "plain",
			CA: field("ldap_ca"), BindDN: field("ldap_bind"), BaseDN: field("ldap_base"),
			AdminGroup: field("ldap_admins"), HostGroup: field("ldap_hosts"),
		},
	}
	// A group of each directory for each configured site, and for no other.
	settings.OIDC.Suggest, settings.LDAP.Suggest = map[string]string{}, map[string]string{}
	for _, site := range h.settings.Get().Sites {
		settings.OIDC.Suggest[site.Code] = field("oidc_suggest_" + site.Code)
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

	err := h.sources.Save(settings, r.PostFormValue("ldap_password"))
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
		// The read below asks Microsoft Graph; this asks what a sign-in asks.
		if err := h.sources.Reach(ctx); err != nil {
			web.Note(ctx, slog.String("entra_id_error", err.Error()))
			code, said = http.StatusBadGateway, append(said, "Entra ID did not respond. Microsoft sign-in is unavailable.")
		}
	}
	found, answered := h.directorySaid(ctx)
	if !answered {
		code = http.StatusBadGateway
	}
	h.reply(w, r, code, "sources", user, page, strings.Join(append(said, found...), " "))
}

// directorySaid reads the directories now, as the day's read does, and says
// what the read found in words for a page. Its second answer is whether
// every directory answered.
func (h *Handler) directorySaid(ctx context.Context) ([]string, bool) {
	read, err := h.ReadDirectory(ctx)
	var said []string
	if err != nil {
		web.Note(ctx, slog.String("directory_error", err.Error()))
	}
	for _, source := range read.Sources {
		said = append(said, source.words())
	}
	if read.Joined > 0 {
		web.Note(ctx, slog.Int("joined_users", read.Joined))
		said = append(said, fmt.Sprintf("Joined with the account the same person has from the other directory: %d.", read.Joined))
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

// syncDirectory is the Sync directories button of the Users and the Sign-in
// page: the day's read, now, and what it found. Each page answers with
// itself.
func (h *Handler) syncDirectory(w http.ResponseWriter, r *http.Request) (int, string) {
	if len(h.directories()) == 0 {
		return http.StatusConflict, "No directory is on."
	}
	bePatient(w)
	web.Note(r.Context(), slog.String("sources", "sync"))
	said, answered := h.directorySaid(r.Context())
	if !answered {
		return http.StatusBadGateway, strings.Join(said, " ")
	}
	return http.StatusOK, strings.Join(said, " ")
}

// words says what a read of one directory came to, for the page. What the
// directory itself said is in the log.
func (s SourceRead) words() string {
	found := "under the search base"
	if s.Source == store.SourceOIDC {
		found = "in the groups"
	}
	switch {
	case errors.Is(s.Err, errTogether):
		return fmt.Sprintf("Connected to %s, but the groups of a site have more than %d people together. The site's previous list is kept.", s.Label, store.MaxSuggested)
	case errors.Is(s.Err, auth.ErrTooMany):
		return fmt.Sprintf("Connected to %s, but a group has more than %d members. Its previous list is kept.", s.Label, auth.MaxPeople)
	case s.Err != nil && s.Source == store.SourceOIDC:
		return "Entra ID could not be read: " + whyNotMicrosoft(s.Err)
	case s.Err != nil:
		return "Active Directory sign-in is unavailable: " + whyNot(s.Err)
	case s.HostGroup:
		return fmt.Sprintf("Connected to %s. Found %s: Administrators %d, Hosts %d.", s.Label, found, s.Administrators, s.Hosts)
	}
	return fmt.Sprintf("Connected to %s. Found %s: Administrators %d.", s.Label, found, s.Administrators)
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

// whyNotMicrosoft says why a group of the tenant was not read.
func whyNotMicrosoft(err error) string {
	refused, isRefused := errors.AsType[*m365.Refused](err)
	switch {
	case errors.Is(err, auth.ErrOff):
		return "the registration on the Microsoft 365 page is not set up."
	case isRefused && refused.Status == http.StatusForbidden:
		return "the registration lacks a permission. See the Microsoft 365 page."
	case isRefused && refused.Status == http.StatusNotFound:
		return "the tenant has no group of that object ID."
	case isRefused:
		return "Microsoft refused the registration. See the Microsoft 365 page."
	}
	return "Microsoft did not answer."
}

// errTogether: the groups a site has in the two directories hold more
// people together than a tablet suggests.
var errTogether = errors.New("the site's groups have too many people together")

// Directory is what a read of the directories found.
type Directory struct {
	// Sources is what each directory that is on gave, Entra ID first.
	Sources []SourceRead
	// Joined is how many rows went because the read showed each to be a
	// person the record already had under another source.
	Joined int
	// Silent is, by its name, why a server of Active Directory did not answer
	// while the other did and the read was made.
	Silent map[string]error
	// Suggested is, for each site whose groups were read, how many people a
	// tablet there suggests from them.
	Suggested []SitePeople
}

// SourceRead is what the read of one directory came to.
type SourceRead struct {
	// Source is the directory as the record names it, and Label as a page
	// does.
	Source, Label string
	// Administrators and Hosts are how many people the two groups gave each
	// role. Someone in both is an Administrator and counts as one. HostGroup
	// is false where no Hosts' group is named.
	Administrators, Hosts int
	HostGroup             bool
	// Err is why the directory, or a group of it, was not read.
	Err error
}

// SitePeople is a site and how many people its groups have.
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
// names held to the rule of a typed line, and the values that tie a
// person's identities together taken whole or not at all, since a value
// that was cut would be somebody else's.
func known(p auth.Person, role string) store.Listed {
	listed := store.Listed{Name: named(p.Name, p.Subject), SignIn: named(p.SignIn, ""), Role: role}
	if upn, ok := visit.Line(p.UPN); ok && len(upn) <= 254 {
		listed.UPN = upn
	}
	if securityIdentifier.MatchString(p.SID) {
		listed.SID = p.SID
	}
	if was, ok := visit.Line(p.Was); ok && len(was) <= 255 {
		listed.Was = was
	}
	if mail, ok := visit.Email(p.Mail); ok {
		listed.Mail = mail
	}
	return listed
}

// sitePerson is what a directory said of one of a site's people, as the
// record keeps it. The user principal name is what one person has in both
// directories, so it is the person's key; someone without one is whoever
// their directory says they are. A name that cannot be shown is no name,
// and the person is then left out.
func sitePerson(source string, p auth.Person) store.Person {
	one := store.Person{Key: source + ":" + p.Subject, Name: named(p.Name, "")}
	if upn, ok := visit.Line(p.UPN); ok && upn != "" && len(upn) <= 254 {
		one.Key, one.UPN = strings.ToLower(upn), upn
	}
	if mail, ok := visit.Email(p.Mail); ok {
		one.Mail = mail
	}
	if source == store.SourceOIDC {
		one.Entra = p.Subject
	}
	return one
}

// each makes one person of those whom two directories both named: the first
// to name them gives the name, and each gives what the other did not say.
func each(people []store.Person) []store.Person {
	at := map[string]int{}
	once := make([]store.Person, 0, len(people))
	for _, p := range people {
		i, known := at[p.Key]
		if !known {
			at[p.Key] = len(once)
			once = append(once, p)
			continue
		}
		one := &once[i]
		one.Mail, one.UPN, one.Entra = cmp.Or(one.Mail, p.Mail), cmp.Or(one.UPN, p.UPN), cmp.Or(one.Entra, p.Entra)
	}
	return once
}

// directory is one directory as a read takes it: its two groups that may
// sign in, the group of each site, and the way a group's people are asked
// for.
type directory struct {
	source, label string
	admins, hosts string
	suggest       map[string]string
	members       func(context.Context, string) ([]auth.Person, error)
}

// directories lists the directories that are on, Entra ID first.
func (h *Handler) directories() []directory {
	settings := h.sources.Settings()
	var list []directory
	if o := settings.OIDC; o.On {
		list = append(list, directory{store.SourceOIDC, "Entra ID", o.AdminGroup, o.HostGroup, o.Suggest, h.sources.EntraMembers})
	}
	if l := settings.LDAP; l.On {
		list = append(list, directory{store.SourceLDAP, "Active Directory", l.AdminGroup, l.HostGroup, l.Suggest, h.sources.Members})
	}
	return list
}

// people brings one directory's two groups into the record, and returns
// what they held.
func (h *Handler) people(ctx context.Context, d directory) (SourceRead, int, error) {
	read := SourceRead{Source: d.source, Label: d.label, HostGroup: d.hosts != ""}
	listed := map[string]store.Listed{}
	// The Hosts first: someone in both groups is an Administrator.
	for _, of := range []struct{ group, role string }{{d.hosts, store.RoleHost}, {d.admins, store.RoleAdministrator}} {
		if of.group == "" {
			continue
		}
		people, err := d.members(ctx, of.group)
		if err != nil {
			return read, 0, err
		}
		for _, person := range people {
			listed[person.Subject] = known(person, of.role)
		}
	}
	for _, person := range listed {
		if person.Role == store.RoleAdministrator {
			read.Administrators++
		} else {
			read.Hosts++
		}
	}
	joined, err := h.store.KnowSourceUsers(ctx, d.source, listed, h.now())
	return read, joined, err
}

// ReadDirectory brings what the record knows of the directories up to
// date. The people of each directory's two groups become users before they
// first sign in, so that the Users page shows who can and an Administrator
// can give a Host its sites, and the people of each site's suggestion
// groups become that site's people, whose names its tablet suggests. The scheduler runs
// it once a day and the sources page after every save. A directory that
// fails leaves what its last read found, stops no other, and raises the
// alert, which names it; a site without a group, or with every directory
// turned off, is left with its Hosts' names alone.
func (h *Handler) ReadDirectory(ctx context.Context) (Directory, error) {
	var found Directory
	var errs []error
	all := h.directories()
	// down is the directories that are not asked again in this read, and
	// wrong those the alert names.
	down, wrong := map[string]bool{}, map[string]bool{}
	fault := func(d directory, i int, err error) {
		errs, wrong[d.label] = append(errs, fmt.Errorf("%s: %w", d.label, err)), true
		if found.Sources[i].Err == nil {
			found.Sources[i].Err = err
		}
	}
	for i, d := range all {
		read, joined, err := h.people(ctx, d)
		found.Sources, found.Joined = append(found.Sources, read), found.Joined+joined
		if err != nil {
			fault(d, i, err)
			down[d.source] = true
		}
	}

	// Sites often name one group: each group is asked once in a read.
	asked := map[[2]string][]store.Person{}
	for _, site := range h.settings.Get().Sites {
		var people []store.Person
		grouped, whole := false, true
		for i, d := range all {
			group := d.suggest[site.Code]
			if group == "" {
				continue
			}
			grouped = true
			if down[d.source] {
				whole = false
				continue
			}
			key := [2]string{d.source, group}
			if _, known := asked[key]; !known {
				members, err := d.members(ctx, group)
				if err != nil {
					fault(d, i, fmt.Errorf("the names for %s: %w", site.Code, err))
					// A directory that stopped answering, or a read that was told
					// to stop, is not waited for once more for every site.
					down[d.source] = errors.Is(err, auth.ErrUnavailable) || ctx.Err() != nil
					whole = false
					continue
				}
				list := make([]store.Person, 0, len(members))
				for _, member := range members {
					if one := sitePerson(d.source, member); one.Name != "" {
						list = append(list, one)
					}
				}
				asked[key] = list
			}
			people = append(people, asked[key]...)
		}
		// A site with a group that was not read keeps the people it has.
		if !whole {
			continue
		}
		// One person of two directories is one of the site's people.
		people = each(people)
		// Each group may be within what is read, and the two over what a tablet
		// suggests. A list is not cut short without a word: the site keeps the
		// people it has, and the read says why.
		if len(people) > store.MaxSuggested {
			for i, d := range all {
				if d.suggest[site.Code] != "" {
					fault(d, i, fmt.Errorf("the names for %s: %w", site.Code, errTogether))
				}
			}
			continue
		}
		if grouped {
			found.Suggested = append(found.Suggested, SitePeople{Site: site.Code, People: len(people)})
		}
		errs = append(errs, h.store.SetSitePeople(ctx, site.Code, people))
	}
	// A read is answered while either of two servers is there. Each is asked
	// by itself as well, so that the one that is gone is an error of the
	// read, and the alert, before the day the other goes too.
	if l := h.sources.Settings().LDAP; l.On && l.Secondary != "" && !wrong["Active Directory"] {
		found.Silent = h.sources.Silent(ctx)
		for _, server := range slices.Sorted(maps.Keys(found.Silent)) {
			errs, wrong["Active Directory"] = append(errs, fmt.Errorf("the server %s: %w", server, found.Silent[server])), true
		}
	}
	err := errors.Join(errs...)
	h.faulty.Store(strings.Join(slices.Sorted(maps.Keys(wrong)), " and "))
	h.alerts.Set(web.DirectoryFailed, err != nil)
	return found, err
}
