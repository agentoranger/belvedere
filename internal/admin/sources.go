package admin

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/agentoranger/visitor-kiosk/internal/auth"
	"github.com/agentoranger/visitor-kiosk/internal/certs"
	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/web"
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
	Authorities []certs.Info

	notice
	// Found is what a save learned by trying the sources; Warnings is what
	// it learned that is wrong.
	Found    []string
	Warnings []string
}

// siteGroup is a site and the directory group its tablet's names are read
// from.
type siteGroup struct {
	Site  string
	Group string
}

func (h *Handler) sourcesData(settings auth.Settings) sourcesPage {
	page := sourcesPage{
		Settings: settings, HasSecret: h.sources.HasSecret(), HasPassword: h.sources.HasPassword(),
		Redirect: h.sources.RedirectURL(),
	}
	if _, list, err := certs.Authorities([]byte(settings.LDAP.CA), h.now()); err == nil {
		for _, authority := range list {
			page.Authorities = append(page.Authorities, certs.Describe(authority, nil))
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
	h.render(w, r, http.StatusOK, "sources", user, h.sourcesData(h.sources.Settings()))
}

// saveSources stores the page's form, and then tries what was turned on, so
// that the Administrator learns now whether it leads anywhere. A source
// that does not answer is saved all the same: it may be the network that is
// wrong, and the local accounts sign in whatever this page holds.
func (h *Handler) saveSources(w http.ResponseWriter, r *http.Request, user store.User) {
	ctx := r.Context()
	field := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	settings := auth.Settings{
		RequireFactor: field("factor") != "",
		OIDC: auth.OIDC{
			On: field("oidc_on") != "", Issuer: field("oidc_issuer"), ClientID: field("oidc_client"),
			AdminRole: field("oidc_admin"), HostRole: field("oidc_host"),
		},
		LDAP: auth.LDAP{
			On: field("ldap_on") != "", Host: field("ldap_host"), Plain: field("ldap_security") == "plain",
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
		page := h.sourcesData(settings)
		page.Problem = problem
		h.render(w, r, http.StatusBadRequest, "sources", user, page)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}

	page := h.sourcesData(h.sources.Settings())
	page.Done = "The settings are saved."
	if page.OIDC.On {
		if err := h.sources.Reach(ctx); err != nil {
			web.Note(ctx, slog.String("entra_id_error", err.Error()))
			page.Warnings = append(page.Warnings, "Entra ID did not answer at that issuer. Sign-in through Microsoft fails until it does.")
		} else {
			page.Found = append(page.Found, "Entra ID answered.")
		}
	}
	read, err := h.ReadDirectory(ctx)
	switch {
	case err != nil:
		web.Note(ctx, slog.String("directory_error", err.Error()))
		page.Warnings = append(page.Warnings, directoryWords(err))
	case page.LDAP.On && page.LDAP.HostGroup != "":
		page.Found = append(page.Found, fmt.Sprintf("Active Directory answered: the Hosts' group has %d people. Each can be given sites on the Users page.", read.Hosts))
	case page.LDAP.On:
		page.Found = append(page.Found, "Active Directory answered.")
	}
	for _, site := range read.Suggested {
		page.Found = append(page.Found, fmt.Sprintf("The tablet at %s suggests the %d people of its group, and the Hosts of the site.", site.Site, site.People))
	}
	h.render(w, r, http.StatusOK, "sources", user, page)
}

// directoryWords says what was wrong with a read of the directory, in
// words for the page. What the directory itself said is in the log.
func directoryWords(err error) string {
	why := "it could not be reached, or refused the search."
	switch {
	case errors.Is(err, auth.ErrTooMany):
		return fmt.Sprintf("Active Directory answered, and a group has more than %d people, which is more than are read. What the last read found of it stays.", auth.MaxPeople)
	case errors.Is(err, auth.ErrReader):
		why = "it refused the reading account's name or password."
	case errors.Is(err, auth.ErrCertificate):
		why = "its certificate is not one the pasted authority signed, or not for that server name."
	}
	return "Active Directory did not answer as it is set up here: " + why + " Sign-in through it fails until it does."
}

// Directory is what a read of Active Directory found.
type Directory struct {
	// Hosts is how many people the Hosts' group has.
	Hosts int
	// Suggested is, for each site whose group was read, how many people a
	// tablet there suggests from it.
	Suggested []SitePeople
}

// SitePeople is a site and how many people its group has.
type SitePeople struct {
	Site   string
	People int
}

// ReadDirectory brings what the record knows of Active Directory up to
// date. The people of the Hosts' group become users, whom an Administrator
// can give sites before they first sign in, and the people of each site's
// suggestion group become the names that site's tablet suggests. The
// scheduler runs it once a day and the sources page after every save. A
// read that fails leaves what the last one found and raises the alert; a
// site without a group, or a directory that is turned off, leaves that
// site with its Hosts' names alone.
func (h *Handler) ReadDirectory(ctx context.Context) (Directory, error) {
	l := h.sources.Settings().LDAP
	var found Directory
	hosts := map[string]string{}
	var err error
	if l.On && l.HostGroup != "" {
		var people []auth.Person
		if people, err = h.sources.Members(ctx, l.HostGroup); err == nil {
			for _, person := range people {
				hosts[person.Subject] = person.Name
			}
		}
	} else if l.On {
		// With no Hosts' group there is still an account to try.
		_, err = h.sources.Members(ctx, l.AdminGroup)
	}
	if err == nil && l.On {
		err = h.store.KnowSourceUsers(ctx, store.SourceLDAP, store.RoleHost, hosts, h.now())
	}
	found.Hosts = len(hosts)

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
					list = append(list, person.Name)
				}
				asked[group] = list
			}
			names = asked[group]
			found.Suggested = append(found.Suggested, SitePeople{Site: site.Code, People: len(names)})
		}
		errs = append(errs, h.store.SetDirectoryPeople(ctx, site.Code, names))
	}
	err = errors.Join(errs...)
	h.alerts.Set(web.DirectoryFailed, err != nil)
	return found, err
}
