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
	"strings"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// sourcesPage is the Authentication page, which configures the sign-in
// sources. It never contains the directory account's password, only
// whether one is stored.
type sourcesPage struct {
	auth.Settings
	HasPassword bool
	// Port is the directory's port when it differs from the default port
	// for the selected connection security, and empty otherwise.
	Port string
	// Suggest lists, for each configured site, the groups whose members
	// that site's tablet suggests.
	Suggest []siteGroup
	// Registered is true while a Microsoft 365 registration exists through
	// which Entra ID can be reached. Returns is true while a public address
	// exists for Entra ID to redirect a sign-in back to.
	Registered, Returns bool
	// Authorities are the stored CA certificates against which the
	// directory's certificate is checked.
	Authorities []trusted
	// Untrusted is the reason why the CA certificates cannot be used, as
	// when one has expired, and empty otherwise.
	Untrusted string
	// Sync is true while a directory is enabled in the saved settings and
	// can be synchronized.
	Sync bool
	// Fault says that the saved settings were rejected at startup, which
	// left both directories disabled, and why. Without it the page would
	// show two sources that are simply off. It is empty otherwise.
	Fault string
}

// siteGroup is a site and the two groups from which its tablet's name
// suggestions are read: the Entra ID group by object ID, and the Active
// Directory group by distinguished name.
type siteGroup struct {
	Site  string
	Entra string
	Group string
}

func (h *Handler) sourcesData(settings auth.Settings) sourcesPage {
	page := sourcesPage{
		Settings: settings, HasPassword: h.sources.HasPassword(),
		Registered: h.sources.Registered(), Returns: h.sources.RedirectURL() != "", Sync: len(h.directories()) > 0,
	}
	page.Authorities, page.Untrusted = h.authorities(settings.LDAP.CA)
	if err := h.sources.Fault(); err != nil {
		page.Fault = "The stored settings were rejected at startup, and both directories are disabled."
		// A setting that fails its check has a message for the page. Any
		// other reason, such as a file that does not parse, is in the log.
		if problem, ok := wordsOf[auth.Problem](err); ok {
			page.Fault += " " + problem
		}
	}
	for _, site := range h.settings.Get().Sites {
		page.Suggest = append(page.Suggest, siteGroup{Site: site.Code, Entra: settings.OIDC.Suggest[site.Code], Group: settings.LDAP.Suggest[site.Code]})
	}
	usual := auth.PortLDAPS
	if settings.LDAP.Plain {
		usual = auth.PortLDAP
	}
	page.Port = shownPort(settings.LDAP.Port, usual)
	return page
}

func (h *Handler) sourcesPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, "sources", user, h.sourcesData(h.sources.Settings()))
}

// saveSources saves the page's form, then tests the enabled sources so
// that the Administrator learns at once whether they work. A source that
// does not respond is saved anyway: the network may be at fault, and local
// accounts can sign in whatever this page contains.
func (h *Handler) saveSources(w http.ResponseWriter, r *http.Request, user store.User) {
	// The page's other button sends no form fields and saves nothing.
	if r.PostFormValue("action") == "sync" {
		code, said := h.syncDirectory(w, r)
		h.reply(w, r, code, "sources", user, h.sourcesData(h.sources.Settings()), said)
		return
	}
	bePatient(w)
	ctx := r.Context()
	settings := auth.Settings{
		RequireFactor: formValue(r, "factor") != "",
		OIDC:          auth.OIDC{On: formValue(r, "oidc_on") != "", AdminGroup: formValue(r, "oidc_admins"), HostGroup: formValue(r, "oidc_hosts")},
		LDAP: auth.LDAP{
			On: formValue(r, "ldap_on") != "", Host: formValue(r, "ldap_host"), Secondary: formValue(r, "ldap_secondary"), Plain: formValue(r, "ldap_security") == "plain",
			CA: formValue(r, "ldap_ca"), BindDN: formValue(r, "ldap_bind"), BaseDN: formValue(r, "ldap_base"),
			AdminGroup: formValue(r, "ldap_admins"), HostGroup: formValue(r, "ldap_hosts"),
		},
	}
	// Save one group per directory for each configured site, and for no
	// other site.
	settings.OIDC.Suggest, settings.LDAP.Suggest = map[string]string{}, map[string]string{}
	for _, site := range h.settings.Get().Sites {
		settings.OIDC.Suggest[site.Code] = formValue(r, "oidc_suggest_"+site.Code)
		settings.LDAP.Suggest[site.Code] = formValue(r, "ldap_suggest_"+site.Code)
	}
	settings.LDAP.Port = port(r, "ldap_port")
	web.Note(ctx, slog.String("sources", "save"), slog.Bool("entra_id", settings.OIDC.On),
		slog.Bool("active_directory", settings.LDAP.On), slog.Bool("plain_ldap", settings.LDAP.On && settings.LDAP.Plain),
		slog.Bool("require_factor", settings.RequireFactor))

	err := h.sources.Save(settings, r.PostFormValue("ldap_password"))
	if problem, ok := wordsOf[auth.Problem](err); ok {
		h.reject(w, r, "sources", user, h.sourcesData(settings), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "authentication")

	// The save tests the sources and includes the results in its response.
	// A source that did not respond makes the response an error, although
	// the settings are saved.
	page := h.sourcesData(h.sources.Settings())
	code, said := http.StatusOK, []string{"Successfully saved the settings."}
	if page.OIDC.On {
		// The directory sync below calls Microsoft Graph. Reach tests what
		// a sign-in uses.
		if err := h.sources.Reach(ctx); err != nil {
			web.Note(ctx, slog.String("entra_id_error", err.Error()))
			code, said = http.StatusBadGateway, append(said, "Failed to connect to Entra ID: Microsoft did not respond. Microsoft sign-in is unavailable.")
		}
	}
	found, answered := h.directorySaid(ctx)
	if !answered {
		code = http.StatusBadGateway
	}
	h.reply(w, r, code, "sources", user, page, strings.Join(append(said, found...), "\n"))
}

// directorySaid runs the directory sync now, as the daily directory sync
// does, and returns its results as text for a page, each of which the
// notice shows on a line of its own. The second result reports whether
// every directory responded.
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
		said = append(said, "Successfully linked "+counted(read.Joined, "account")+" across directories.")
	}
	if read.Unlinked > 0 {
		web.Note(ctx, slog.Int("unlinked_users", read.Unlinked))
		said = append(said, "Successfully unlinked "+counted(read.Unlinked, "account")+" with different security identifiers.")
	}
	if len(read.Suggested) > 0 {
		groups := make([]string, len(read.Suggested))
		for i, site := range read.Suggested {
			groups[i] = fmt.Sprintf("%s %d", site.Site, site.People)
		}
		said = append(said, "Successfully synchronized suggestion group members: "+strings.Join(groups, ", ")+".")
	}
	for _, server := range slices.Sorted(maps.Keys(read.Silent)) {
		said = append(said, "Failed to connect to server "+server+": "+whyNot(read.Silent[server]))
	}
	return said, err == nil
}

// syncDirectory handles the Sync directories button of the Users page and
// the Authentication page. It runs the daily directory sync now and
// returns its results. Each page responds with itself.
func (h *Handler) syncDirectory(w http.ResponseWriter, r *http.Request) (int, string) {
	if len(h.directories()) == 0 {
		return http.StatusConflict, "No directory is enabled."
	}
	bePatient(w)
	web.Note(r.Context(), slog.String("sources", "sync"))
	said, answered := h.directorySaid(r.Context())
	if !answered {
		return http.StatusBadGateway, strings.Join(said, "\n")
	}
	return http.StatusOK, strings.Join(said, "\n")
}

// words returns the result of one directory's sync as text for the page.
// A group that was not read is named as the Authentication page labels its
// field. The directory's own error message is in the log.
func (s SourceRead) words() string {
	group := "group"
	if fault, ok := errors.AsType[*groupFault](s.Err); ok {
		group = fault.group
	}
	switch {
	case errors.Is(s.Err, errTogether):
		return fmt.Sprintf("Failed to synchronize the %s from %s: the groups have more than %s members combined. The previous list is kept.", group, s.Label, thousands(store.MaxSuggested))
	case errors.Is(s.Err, auth.ErrTooMany):
		return fmt.Sprintf("Failed to synchronize the %s from %s: the group has more than %s members. The previous list is kept.", group, s.Label, thousands(auth.MaxPeople))
	case errors.Is(s.Err, auth.ErrNoGroup):
		return fmt.Sprintf("Failed to synchronize the %s from %s: the group does not exist. The previous list is kept.", group, s.Label)
	case s.Err != nil && s.Source == store.SourceOIDC:
		return "Failed to synchronize from Entra ID: " + whyNotMicrosoft(s.Err)
	case errors.Is(s.Err, auth.ErrSearch):
		// The server accepted the connection and the bind account, so
		// sign-in is not known to be affected.
		return "Failed to synchronize from Active Directory: the server did not complete the search for the " + group + "."
	case s.Err != nil:
		return "Failed to connect to Active Directory: " + whyNot(s.Err)
	case s.HostGroup:
		return fmt.Sprintf("Successfully synchronized %s and %s from %s.", counted(s.Administrators, "administrator"), counted(s.Hosts, "host"), s.Label)
	}
	return fmt.Sprintf("Successfully synchronized %s from %s.", counted(s.Administrators, "administrator"), s.Label)
}

// whyNot explains why the directory, or one of its servers, did not
// respond.
func whyNot(err error) string {
	switch {
	case errors.Is(err, auth.ErrReader):
		return "the server rejected the Bind DN or Bind password."
	case errors.Is(err, auth.ErrCertificate):
		return "the server's certificate is not issued by the configured CA or does not match the hostname."
	}
	return "the server is unreachable or rejected the connection."
}

// whyNotMicrosoft explains why the groups in the tenant were not read.
func whyNotMicrosoft(err error) string {
	refused, isRefused := errors.AsType[*m365.Refused](err)
	switch {
	case errors.Is(err, auth.ErrOff):
		return "the Microsoft 365 app registration is not configured. Configure it on the Microsoft 365 page."
	case isRefused && refused.Status == http.StatusForbidden:
		return "the app registration is missing a permission. See the Microsoft 365 page."
	case isRefused:
		return "Microsoft rejected the app registration. See the Microsoft 365 page."
	}
	return "Microsoft did not respond."
}

// errTogether reports that a site's groups in the two directories have
// more members combined than a tablet suggests.
var errTogether = errors.New("the site's groups have too many members in total")

// groupFault is the reason a sync did not use a group, with the group as
// the Authentication page labels its field: the Administrators group, the
// Hosts group, or the suggestion group for a site.
type groupFault struct {
	group string
	err   error
}

func (g *groupFault) Error() string { return "the " + g.group + ": " + g.err.Error() }
func (g *groupFault) Unwrap() error { return g.err }

// Directory is the result of a directory sync.
type Directory struct {
	// Sources holds the result for each enabled directory, Entra ID first.
	Sources []SourceRead
	// Joined is the number of user rows removed because the sync showed
	// that each was a person the record already had under another source.
	Joined int
	// Unlinked is the number of Entra ID accounts that left a person's row
	// because the sync showed that the row's two accounts have different
	// security identifiers.
	Unlinked int
	// Silent maps the name of an Active Directory server to the reason it
	// did not respond, while the other server did and the sync completed.
	Silent map[string]error
	// Suggested lists, for each site whose groups were read, how many
	// people a tablet there suggests from them.
	Suggested []SitePeople
}

// SourceRead is the result of one directory's sync.
type SourceRead struct {
	// Source is the directory's name in the record, and Label its name on
	// a page.
	Source, Label string
	// Administrators and Hosts are the number of people to whom the two
	// groups gave each role. Someone in both groups is an Administrator
	// and is counted once. HostGroup is false when no Hosts group is set.
	Administrators, Hosts int
	HostGroup             bool
	// Err is the reason the directory, or one of its groups, was not read.
	Err error
}

// SitePeople is a site and the number of people in its groups.
type SitePeople struct {
	Site   string
	People int
}

// named applies the rule for every line a person types here, and the
// limit on a name's length, to a name from a sign-in source. Directory
// names were typed by someone too: a tablet suggests them, and a check-in
// rejects a host name that breaks the rule. A name that cannot be
// displayed is replaced by other.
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

// securityIdentifier matches a security identifier (SID) in text form.
var securityIdentifier = regexp.MustCompile(`^S-1(-[0-9]{1,20}){2,16}$`)

// known converts a source's data about a person into the form the record
// stores. Both names must follow the rule for a typed line. The values
// that link a person's identities are kept whole or dropped, because a
// truncated value could identify someone else.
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

// sitePerson converts a directory's data about one of a site's people into
// the form the record stores. A person has the same user principal name in
// both directories, so the UPN is the person's key. A person without a UPN
// is keyed by their directory's own identifier. A name that cannot be
// displayed becomes empty, and the person is then left out.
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

// each merges a person listed by both directories into one entry. The
// first directory to list the person provides the name, and each fills in
// the values the other lacks.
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

// directory describes one directory for a sync: its two groups whose
// members may sign in, the suggestion group of each site, and the function
// that fetches a group's members.
type directory struct {
	source, label string
	admins, hosts string
	suggest       map[string]string
	members       func(context.Context, string) ([]auth.Person, error)
}

// directories lists the enabled directories, Entra ID first.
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

// people syncs the members of one directory's two sign-in groups into the
// record and returns the counts. The accounts follow the two lists
// together, so when either group cannot be read, no account is changed:
// a list without one group's members would remove every prepared account
// of that role, with its sites.
func (h *Handler) people(ctx context.Context, d directory) (read SourceRead, joined, unlinked int, _ error) {
	read = SourceRead{Source: d.source, Label: d.label, HostGroup: d.hosts != ""}
	listed := map[string]store.Listed{}
	// Read the Hosts group first, so that someone in both groups ends up
	// as an Administrator.
	for _, of := range []struct{ group, role, name string }{
		{d.hosts, store.RoleHost, "Hosts group"}, {d.admins, store.RoleAdministrator, "Administrators group"},
	} {
		if of.group == "" {
			continue
		}
		people, err := d.members(ctx, of.group)
		if err != nil {
			return read, 0, 0, &groupFault{of.name, err}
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
	joined, unlinked, err := h.store.KnowSourceUsers(ctx, d.source, listed, h.now())
	return read, joined, unlinked, err
}

// ReadDirectory runs the directory sync: it updates the record's data from
// the directories. The members of each directory's two sign-in groups
// become users before they first sign in, so that the Users page lists
// everyone who can sign in and an Administrator can assign a Host's sites.
// The members of each site's suggestion groups become that site's people,
// whose names its tablet suggests. The scheduler runs the sync once a day,
// and the sources page runs it after every save. A directory that fails
// keeps the data from its last successful sync, does not stop the other
// directory, and raises the alert, which names it. A group that cannot be
// used, because it does not exist or has too many members, is skipped in
// the same way: what it lists is kept as it was, the alert is raised, and
// every other group is still read. A site without a group, or with every
// directory disabled, is left with only its Hosts' names.
func (h *Handler) ReadDirectory(ctx context.Context) (Directory, error) {
	var found Directory
	var errs []error
	all := h.directories()
	// down holds the directories that are not queried again in this sync,
	// and wrong holds the ones the alert names.
	down, wrong := map[string]bool{}, map[string]bool{}
	fault := func(d directory, i int, err error) {
		errs, wrong[d.label] = append(errs, fmt.Errorf("%s: %w", d.label, err)), true
		if found.Sources[i].Err == nil {
			found.Sources[i].Err = err
		}
		// A directory that stopped responding, or a sync that was canceled,
		// would cost every remaining group its timeout. A directory that
		// answered, and whose answer is that one group cannot be used, is
		// still asked for the others.
		if errors.Is(err, auth.ErrUnavailable) || ctx.Err() != nil {
			down[d.source] = true
		}
	}
	for i, d := range all {
		read, joined, unlinked, err := h.people(ctx, d)
		found.Sources = append(found.Sources, read)
		found.Joined, found.Unlinked = found.Joined+joined, found.Unlinked+unlinked
		if err != nil {
			fault(d, i, err)
		}
	}

	// Sites often share a group, so each group is fetched once per sync,
	// whether it could be read or not: a group over the member limit costs
	// a read of the whole limit each time it is asked for.
	type fetched struct {
		people []store.Person
		err    error
	}
	asked := map[[2]string]fetched{}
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
			got, known := asked[key]
			if !known {
				var members []auth.Person
				members, got.err = d.members(ctx, group)
				for _, member := range members {
					if one := sitePerson(d.source, member); one.Name != "" {
						got.people = append(got.people, one)
					}
				}
				asked[key] = got
			}
			if got.err != nil {
				fault(d, i, &groupFault{"suggestion group for " + site.Code, got.err})
				whole = false
				continue
			}
			people = append(people, got.people...)
		}
		// A site with a group that was not read keeps its current people.
		if !whole {
			continue
		}
		// A person listed in both directories counts once.
		people = each(people)
		// Each group can be within the read limit while the two together
		// exceed what a tablet suggests. The list is never truncated
		// silently: the site keeps its current people, and the sync
		// reports why.
		if len(people) > store.MaxSuggested {
			for i, d := range all {
				if d.suggest[site.Code] != "" {
					fault(d, i, &groupFault{"suggestion groups for " + site.Code, errTogether})
				}
			}
			continue
		}
		if grouped {
			found.Suggested = append(found.Suggested, SitePeople{Site: site.Code, People: len(people)})
		}
		errs = append(errs, h.store.SetSitePeople(ctx, site.Code, people))
	}
	// A sync that was canceled, by a shutdown or by a browser that left
	// the page before the answer, did not find a directory failing: every
	// group after the cancellation failed for that reason alone. The alert
	// and the directories it names stay as the last complete sync set them.
	if err := ctx.Err(); err != nil {
		return found, err
	}
	// A sync succeeds while either of the two servers responds. Each server
	// is also checked separately, so that a server that is down is reported
	// as a sync error and raises the alert before the other one fails too.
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
