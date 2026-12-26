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
	"strings"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// sourcesPage is the Authentication page. It never holds the directory
// account's password, only whether one is stored.
type sourcesPage struct {
	auth.Settings
	HasPassword bool
	// Port is empty when it is the default for the connection security.
	Port    string
	Suggest []siteGroup
	// Registered means Entra ID can be reached through a Microsoft 365
	// registration; Returns means a public address exists for its redirect.
	Registered, Returns bool
	// trust is for the directory's certificate.
	trust
	Sync bool
	// Fault says why the saved settings were rejected at startup, leaving
	// both directories disabled; without it they would look simply off.
	Fault string
}

// siteGroup is a site and its suggestion groups: the Entra ID group by
// object ID, the Active Directory group by distinguished name.
type siteGroup struct {
	Site  string
	Entra string
	Group string
}

func (h *Handler) sourcesData(settings auth.Settings) sourcesPage {
	page := sourcesPage{
		Settings: settings, HasPassword: h.sources.HasPassword(),
		Registered: h.sources.Registered(), Returns: h.sources.RedirectURL() != "", Sync: len(h.directories()) > 0,
		trust: h.authorities(settings.LDAP.CA),
	}
	if err := h.sources.Fault(); err != nil {
		page.Fault = "The stored settings were rejected at startup, and both directories are disabled."
		// Any other reason, such as a file that does not parse, is in the
		// log.
		if problem, ok := problemOf(err); ok {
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
	h.render(w, r, user, h.sourcesData(h.sources.Settings()))
}

// saveSources saves the form, then tests the enabled sources. A source that
// does not respond is saved anyway: the network may be at fault, and local
// accounts can sign in whatever this page contains.
func (h *Handler) saveSources(w http.ResponseWriter, r *http.Request, user store.User) {
	// The page's other button sends no form fields and saves nothing.
	if r.PostFormValue("action") == "sync" {
		code, said := h.syncDirectory(w, r)
		h.respond(w, r, user, code, h.sourcesData(h.sources.Settings()), said)
		return
	}
	bePatient(w, r)
	ctx := r.Context()
	settings := auth.Settings{
		RequireFactor: ticked(r, "factor"),
		OIDC:          auth.OIDC{On: ticked(r, "oidc_on"), AdminGroup: formValue(r, "oidc_admins"), HostGroup: formValue(r, "oidc_hosts")},
		LDAP: auth.LDAP{
			On: ticked(r, "ldap_on"), Host: formValue(r, "ldap_host"), Secondary: formValue(r, "ldap_secondary"), Plain: formValue(r, "ldap_security") == "plain",
			CA: formValue(r, "ldap_ca"), BindDN: formValue(r, "ldap_bind"), BaseDN: formValue(r, "ldap_base"),
			AdminGroup: formValue(r, "ldap_admins"), HostGroup: formValue(r, "ldap_hosts"),
		},
	}
	// Only configured sites get a group.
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
	if h.unsaved(w, r, user, err, func() content { return h.sourcesData(settings) }) {
		return
	}
	changed(r, "authentication")

	// A source that did not respond makes the response an error, although
	// the settings are saved.
	page := h.sourcesData(h.sources.Settings())
	code, said := http.StatusOK, []string{"Successfully saved the settings."}
	if page.OIDC.On {
		// The sync below tests Microsoft Graph; Reach tests what a sign-in
		// uses.
		if err := h.sources.Reach(ctx); err != nil {
			web.Note(ctx, slog.String("entra_id_error", err.Error()))
			code, said = http.StatusBadGateway, append(said, "Failed to connect to Entra ID: "+m365.Unanswered(err)+" Microsoft sign-in is unavailable.")
		}
	}
	found, status := h.directorySaid(ctx, func(ctx context.Context) (Directory, error) {
		// A sync in progress may have read the settings before this save, and
		// its result would stay until the next daily sync, so the save waits
		// and runs its own.
		h.syncing.Lock()
		defer h.syncing.Unlock()
		return h.readDirectory(ctx)
	})
	if code == http.StatusOK {
		code = status
	}
	h.reply(w, r, user, code, page, strings.Join(append(said, found...), "\n"))
}

// directorySaid runs a directory sync and returns one notice line per
// result, with 200 for a clean sync, 409 for one refused because another is
// in progress, and 502 otherwise.
func (h *Handler) directorySaid(ctx context.Context, run func(context.Context) (Directory, error)) ([]string, int) {
	// It goes on when the browser leaves: the settings saved are in force,
	// and the next sync is due up to a day later.
	read, err := run(context.WithoutCancel(ctx))
	if err != nil {
		web.Note(ctx, slog.String("directory_error", err.Error()))
	}
	if errors.Is(err, ErrSyncInProgress) {
		return []string{"Failed to synchronize the directories: a synchronization is already in progress."}, http.StatusConflict
	}
	var said []string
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
			groups[i] = site.Site + " " + counted(site.People, "member")
		}
		said = append(said, "Successfully synchronized the suggestion groups: "+strings.Join(groups, ", ")+".")
	}
	if len(read.Unsaved) > 0 {
		said = append(said, "Failed to save the host suggestions for "+strings.Join(read.Unsaved, ", ")+". See the service log for details.")
	}
	for _, server := range slices.Sorted(maps.Keys(read.Silent)) {
		said = append(said, "Failed to connect to server "+server+": "+whyNot(read.Silent[server]))
	}
	if err != nil {
		return said, http.StatusBadGateway
	}
	return said, http.StatusOK
}

// syncDirectory handles the Sync directories button of the Users and
// Authentication pages, each of which responds with itself.
func (h *Handler) syncDirectory(w http.ResponseWriter, r *http.Request) (int, string) {
	if len(h.directories()) == 0 {
		return http.StatusConflict, "Failed to synchronize the directories: no directory is enabled."
	}
	bePatient(w, r)
	web.Note(r.Context(), slog.String("sources", "sync"))
	said, code := h.directorySaid(r.Context(), h.ReadDirectory)
	return code, strings.Join(said, "\n")
}

// words returns one directory's sync result for the page, naming a group as
// the Authentication page labels its field. The directory's own error is in
// the log.
func (s SourceRead) words() string {
	group := "group"
	if fault, ok := errors.AsType[*groupFault](s.Err); ok {
		group = fault.group
	}
	switch {
	case errors.Is(s.Err, errUnsaved):
		return "Failed to save the accounts from " + s.Label + ". See the service log for details."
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
		return fmt.Sprintf("Successfully synchronized %s and %s from %s.", counted(s.Administrators, "Administrator"), counted(s.Hosts, "Host"), s.Label)
	}
	return fmt.Sprintf("Successfully synchronized %s from %s.", counted(s.Administrators, "Administrator"), s.Label)
}

func whyNot(err error) string {
	switch {
	case errors.Is(err, auth.ErrReader):
		return "the server rejected the Bind DN or Bind password."
	case errors.Is(err, auth.ErrCertificate):
		return "the server's certificate is not issued by the configured CA or does not match the hostname."
	}
	return "the server is unreachable or rejected the connection."
}

func whyNotMicrosoft(err error) string {
	refused, isRefused := errors.AsType[*m365.Refused](err)
	switch {
	case errors.Is(err, auth.ErrOff):
		return "the " + m365.Unregistered
	case isRefused && refused.Status == http.StatusForbidden:
		return "the app registration is missing a permission. See the Microsoft 365 page."
	case isRefused:
		return "Microsoft rejected the app registration. See the Microsoft 365 page."
	}
	return m365.Unanswered(err)
}

// ErrSyncInProgress is returned by ReadDirectory while another directory
// sync is in progress.
var ErrSyncInProgress = errors.New("a directory sync is already in progress")

// errTogether reports that a site's groups in the two directories have
// more members combined than a tablet suggests.
var errTogether = errors.New("the site's groups have too many members in total")

// errUnsaved reports that a directory was read and its accounts could not
// be stored: the fault is not the directory's.
var errUnsaved = errors.New("the accounts were not saved")

// groupFault is why a sync did not use a group, named as the Authentication
// page labels its field.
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
	// Joined counts user rows removed as a person the record already had
	// under another source.
	Joined int
	// Unlinked counts Entra ID accounts that left a person's row because
	// the row's two accounts have different security identifiers.
	Unlinked int
	// Silent maps an Active Directory server to why it did not respond
	// while the other server did.
	Silent map[string]error
	// Suggested counts, for each site whose groups were read, the people
	// its tablet suggests.
	Suggested []SitePeople
	// Unsaved names the sites whose people were read and not stored.
	Unsaved []string
}

// SourceRead is the result of one directory's sync.
type SourceRead struct {
	// Source is the directory's name in the record, Label its name on a page.
	Source, Label string
	// Someone in both groups is counted once, as an Administrator.
	Administrators, Hosts int
	HostGroup             bool
	// Err is why the directory, or one of its groups, was not read.
	Err error
}

// SitePeople is a site and the number of people in its groups.
type SitePeople struct {
	Site   string
	People int
}

// named applies the typed-line rule and the name length limit to a name
// from a sign-in source, because a tablet suggests it and a check-in
// rejects a host name that breaks the rule. An undisplayable name becomes
// other.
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

// principal returns a user principal name and whether it can be stored: a
// typed line no longer than a sign-in name. The empty name passes.
func principal(text string) (string, bool) {
	upn, ok := visit.Line(text)
	return upn, ok && len(upn) <= maxName
}

// securityIdentifier matches a security identifier (SID) in text form.
var securityIdentifier = regexp.MustCompile(`^S-1(-[0-9]{1,20}){2,16}$`)

// known converts a source's person into the record's form. The values that
// link a person's identities are kept whole or dropped, because a truncated
// value could identify someone else.
func known(p auth.Person, role string) store.Listed {
	listed := store.Listed{Name: named(p.Name, p.Subject), SignIn: named(p.SignIn, ""), Role: role}
	if upn, ok := principal(p.UPN); ok {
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

// sitePerson converts one of a site's people into the record's form, keyed
// by UPN, which is the same in both directories, or else by the directory's
// own identifier. An undisplayable name becomes empty, and the caller drops
// the person.
func sitePerson(source string, p auth.Person) store.Person {
	one := store.Person{Key: source + ":" + p.Subject, Name: named(p.Name, "")}
	if upn, ok := principal(p.UPN); ok && upn != "" {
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

// directory describes one directory for a sync.
type directory struct {
	source, label string
	admins, hosts string
	suggest       map[string]string
	members       func(context.Context, string) ([]auth.Person, error)
}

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

// people syncs one directory's two sign-in groups into the record. When
// either group cannot be read, no account changes: a list without one
// group's members would remove every prepared account of that role, with
// its sites.
func (h *Handler) people(ctx context.Context, d directory) (read SourceRead, joined, unlinked int, _ error) {
	read = SourceRead{Source: d.source, Label: d.label, HostGroup: d.hosts != ""}
	listed := map[string]store.Listed{}
	// Hosts first, so that someone in both groups ends up an Administrator.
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
	if err != nil {
		err = fmt.Errorf("%w: %w", errUnsaved, err)
	}
	return read, joined, unlinked, err
}

// ReadDirectory runs the directory sync daily and on demand. While another
// is in progress, it returns ErrSyncInProgress and changes nothing.
func (h *Handler) ReadDirectory(ctx context.Context) (Directory, error) {
	// A second sync would rewrite the same rows, and each caller would
	// report counts of its own for one change.
	if !h.syncing.TryLock() {
		return Directory{}, ErrSyncInProgress
	}
	defer h.syncing.Unlock()
	return h.readDirectory(ctx)
}

// readDirectory is the sync itself, for ReadDirectory and for a save of the
// Authentication page. The caller holds h.syncing. Sign-in group members
// become users before they first sign in, so that an Administrator can
// assign a Host's sites; suggestion group members become their site's
// people. A failed directory or group keeps its last good data and raises
// the alert, which names the directory; everything else is still read.
func (h *Handler) readDirectory(ctx context.Context) (Directory, error) {
	var found Directory
	var errs []error
	all := h.directories()
	// down holds the directories not queried again in this sync, and wrong
	// the ones the alert names.
	down, wrong := map[string]bool{}, map[string]bool{}
	fault := func(d directory, i int, err error) {
		errs, wrong[d.label] = append(errs, fmt.Errorf("%s: %w", d.label, err)), true
		if found.Sources[i].Err == nil {
			found.Sources[i].Err = err
		}
		// A silent directory or a canceled sync would cost every remaining
		// group its timeout; one bad group does not stop the others.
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

	// Sites often share a group, so each is fetched once per sync, even a
	// failed one: a group over the member limit costs a read of the whole
	// limit each time.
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
		people = store.OnePerKey(people)
		// Two groups within the read limit can together exceed what a
		// tablet suggests. The list is never truncated silently: the site
		// keeps its current people, and the sync reports why.
		if len(people) > store.MaxSuggested {
			for i, d := range all {
				if d.suggest[site.Code] != "" {
					fault(d, i, &groupFault{"suggestion groups for " + site.Code, errTogether})
				}
			}
			continue
		}
		if err := h.store.SetSitePeople(ctx, site.Code, people); err != nil {
			errs, found.Unsaved = append(errs, fmt.Errorf("the people of site %s: %w", site.Code, err)), append(found.Unsaved, site.Code)
		} else if grouped {
			found.Suggested = append(found.Suggested, SitePeople{Site: site.Code, People: len(people)})
		}
	}
	// A sync canceled by a shutdown found no directory failing, so the alert
	// stays as the last complete sync set it.
	if err := ctx.Err(); err != nil {
		return found, err
	}
	// A sync succeeds while either server responds, so each is also checked
	// alone: one that is down raises the alert before the other fails too.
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
