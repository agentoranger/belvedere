package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// signInName matches a local account's sign-in name: lower-case letters,
// digits, dot, hyphen and underscore.
var signInName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// The display labels for sources and roles.
var (
	sourceWords = map[string]string{
		store.SourceLocal: "Local account", store.SourceOIDC: "Entra ID", store.SourceLDAP: "Active Directory",
	}
	roleWords = map[string]string{store.RoleAdministrator: "Administrator", store.RoleHost: "Host"}
)

// siteBox is one site in a Host's list of sites.
type siteBox struct {
	Code string
	On   bool
}

// userRow is one user on the Users page.
type userRow struct {
	ID       int64
	Name     string
	SignIn   string // the account's sign-in names
	Source   string
	Mail     string
	MailFact bool // the address is shown under the name because it is not one of the sign-in names
	Local    bool
	Host     bool
	Disabled bool
	Given    bool // the password was assigned by an Administrator
	Factor   bool
	Linked   bool // Unlink is offered: a name links the person's account in each directory
	Unlinked bool // Relink is offered: an Administrator unlinked the account
	Seen     string
	Sites    []siteBox
	// SitesLabel lists the Host's sites on one line, as the collapsed list
	// shows them.
	SitesLabel string
	Self       bool
	// Action is the URL the row's forms post to. It includes the search,
	// so that the response shows the same list.
	Action string
}

type usersPage struct {
	Rows    []userRow
	MinPass int
	// The create form's values, returned after a rejection.
	SignIn, Name, Role, Mail string
	// Sync is true while a directory is enabled and can be synchronized.
	Sync bool
	// Find is the search text, and Query the same text as a query string
	// ("?q=...") or empty.
	Find, Query string
}

func (h *Handler) usersData(r *http.Request, self store.User) (usersPage, error) {
	page := usersPage{MinPass: auth.MinPassword, Role: store.RoleHost, Sync: len(h.directories()) > 0}
	// The search is read from the URL, also for a POST, because a row's
	// forms post to a URL that includes it.
	if page.Find = strings.TrimSpace(r.URL.Query().Get("q")); page.Find != "" {
		page.Query = "?" + url.Values{"q": {page.Find}}.Encode()
	}
	list, err := h.store.Users(r.Context())
	if err != nil {
		return page, err
	}
	for _, u := range list {
		if !matches(u, page.Find) {
			continue
		}
		row := userRow{
			ID: u.ID, Name: u.Name, Source: sourceWords[u.Source], Mail: u.Mail,
			Local: u.Source == store.SourceLocal, Host: !u.Administrator(), Disabled: u.Disabled,
			Given: u.MustChange, Factor: len(u.TOTPKey) != 0, Seen: h.day(u.SeenAt), Self: u.ID == self.ID,
			Linked: u.Linked(), Unlinked: u.Unlinked(),
			Action: "/admin/users/" + strconv.FormatInt(u.ID, 10) + page.Query,
		}
		if row.Local {
			row.SignIn = u.Subject
		} else if len(u.Identities) > 0 {
			// A person in both directories is one row that names both.
			var sources, names []string
			for _, id := range u.Identities {
				sources = append(sources, sourceWords[id.Source])
				if id.SignIn != "" && !strings.EqualFold(id.SignIn, u.Name) && !slices.Contains(names, id.SignIn) {
					names = append(names, id.SignIn)
				}
			}
			row.Source, row.SignIn = strings.Join(sources, ", "), strings.Join(names, ", ")
		}
		row.MailFact = u.Mail != "" && !slices.ContainsFunc(strings.Split(row.SignIn, ", "), func(name string) bool {
			return strings.EqualFold(name, u.Mail)
		})
		var on []string
		for _, site := range h.settings.Get().Sites {
			row.Sites = append(row.Sites, siteBox{Code: site.Code, On: slices.Contains(u.Sites, site.Code)})
			if slices.Contains(u.Sites, site.Code) {
				on = append(on, site.Code)
			}
		}
		switch {
		case !row.Host:
			row.SitesLabel = "All sites"
		case len(on) == 0:
			row.SitesLabel = "No sites"
		default:
			row.SitesLabel = strings.Join(on, ", ")
		}
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

// matches reports whether a user's name, one of their sign-in names, or
// their email address contains the search text. The match ignores case,
// and an empty search matches everyone. Only a local account's subject is a
// sign-in name. A directory account's subject is the directory's own
// identifier, which no page shows, so a search finds nobody by it.
func matches(u store.User, find string) bool {
	find = strings.ToLower(find)
	fields := []string{u.Name, u.Mail}
	if u.Source == store.SourceLocal {
		fields = append(fields, u.Subject)
	}
	for _, id := range u.Identities {
		fields = append(fields, id.SignIn, id.UPN)
	}
	return slices.ContainsFunc(fields, func(field string) bool {
		return strings.Contains(strings.ToLower(field), find)
	})
}

func (h *Handler) users(w http.ResponseWriter, r *http.Request, user store.User) {
	page, err := h.usersData(r, user)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.render(w, r, "users", user, page)
}

// usersAnswer responds to a change with the updated Users page and the
// change's result.
func (h *Handler) usersAnswer(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, edit func(*usersPage)) {
	page, err := h.usersData(r, user)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if code >= http.StatusBadRequest {
		web.Note(r.Context(), slog.String("refused", said))
	}
	if edit != nil {
		edit(&page)
	}
	h.raiseDefaultPassword(r)
	h.reply(w, r, code, "users", user, page, said)
}

// givenPassword checks and hashes a password that an Administrator assigns
// to an account. The account must change it at its next sign-in.
func (h *Handler) givenPassword(password string) (stored, problem string, err error) {
	if problem = auth.Acceptable(password); problem != "" {
		return "", problem, nil
	}
	stored, err = h.passwords.Hash(password)
	return stored, "", err
}

// changeUsers handles the Users page forms that are not about a single
// user: the new account and the directory sync.
func (h *Handler) changeUsers(w http.ResponseWriter, r *http.Request, user store.User) {
	switch r.PostFormValue("action") {
	case "sync":
		code, said := h.syncDirectory(w, r)
		h.usersAnswer(w, r, user, code, said, nil)
	default:
		h.createUser(w, r, user)
	}
}

// editUser applies the values that one row of the list submitted: the role
// and the email address of a local account, and the sites of a Host. It
// changes only values that differ. It returns what was rejected and what
// was changed, one sentence each.
func (h *Handler) editUser(r *http.Request, self, u store.User) (problems, done []string, err error) {
	ctx := r.Context()
	if role := r.PostFormValue("role"); role != "" && role != u.Role {
		switch {
		// A role applies as soon as it is selected, so one click on their
		// own row would end an Administrator's access. Another
		// Administrator can change it.
		case u.ID == self.ID:
			problems = append(problems, "You cannot change your own role.")
		case u.Source != store.SourceLocal:
			problems = append(problems, "The role of "+u.Name+" is managed by the directory.")
		case roleWords[role] == "":
			problems = append(problems, "Select a role for "+u.Name+".")
		default:
			err := h.store.SetUserRole(ctx, u.ID, role)
			if errors.Is(err, store.ErrLastAdministrator) {
				problems = append(problems, "Failed to change the role of "+u.Name+": at least one enabled local Administrator is required.")
				break
			}
			if err != nil {
				return nil, nil, err
			}
			web.Note(ctx, slog.String("role", role))
			done = append(done, "Successfully changed the role of "+u.Name+" to "+roleWords[role]+".")
		}
	}
	// An Administrator enters the email address of a local account. The
	// address of anyone else comes from the directory.
	if sent, named := r.PostForm["mail"]; named && u.Source == store.SourceLocal && strings.TrimSpace(sent[0]) != u.Mail {
		mail, ok := visit.Email(sent[0])
		if !ok && strings.TrimSpace(sent[0]) != "" {
			problems = append(problems, "Invalid email address for "+u.Name+".")
		} else {
			if err := h.store.SetUserMail(ctx, u.ID, mail); err != nil {
				return nil, nil, err
			}
			web.Note(ctx, slog.Bool("mail", mail != ""))
			done = append(done, "Successfully saved the email address of "+u.Name+".")
		}
	}
	// A Host's row sends "host" with its sites. Without it, a row with no
	// site selected could not be distinguished from a row that has no site
	// list.
	if r.PostFormValue("host") == "" {
		return problems, done, nil
	}
	var sites []string
	for _, site := range h.settings.Get().Sites {
		if slices.Contains(r.PostForm["site"], site.Code) {
			sites = append(sites, site.Code)
		}
	}
	had := slices.DeleteFunc(slices.Clone(u.Sites), func(code string) bool { _, ok := h.site(code); return !ok })
	if slices.Equal(slices.Sorted(slices.Values(sites)), slices.Sorted(slices.Values(had))) {
		return problems, done, nil
	}
	if err := h.store.SetUserSites(ctx, u.ID, sites); err != nil {
		return nil, nil, err
	}
	web.Note(ctx, slog.String("sites", strings.Join(sites, " ")))
	return problems, append(done, "Successfully saved the sites of "+u.Name+"."), nil
}

// createUser creates a local account.
func (h *Handler) createUser(w http.ResponseWriter, r *http.Request, user store.User) {
	signIn := strings.ToLower(strings.TrimSpace(r.PostFormValue("signin")))
	name, clean := visit.Line(r.PostFormValue("name"))
	role := r.PostFormValue("role")
	typed := strings.TrimSpace(r.PostFormValue("mail"))
	mail, addressed := visit.Email(typed)
	back := func(p *usersPage) { p.SignIn, p.Name, p.Role, p.Mail = signIn, name, role, typed }
	problem := ""
	switch {
	case typed != "" && !addressed:
		problem = "Invalid email address."
	case !signInName.MatchString(signIn):
		problem = "Username must be 1 to 64 characters: lowercase letters, digits, periods, hyphens, and underscores, starting with a letter or digit."
	case !clean || name == "" || utf8.RuneCountInString(name) > visit.MaxName:
		problem = "Display name must be 1 to 100 characters."
	case roleWords[role] == "":
		problem = "Select a role."
	}
	if problem != "" {
		h.usersAnswer(w, r, user, http.StatusBadRequest, problem, back)
		return
	}
	stored, problem, err := h.givenPassword(r.PostFormValue("password"))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if problem != "" {
		h.usersAnswer(w, r, user, http.StatusBadRequest, problem, back)
		return
	}
	made, err := h.store.CreateLocalUser(r.Context(), signIn, name, role, stored, h.now())
	if err == nil && mail != "" {
		err = h.store.SetUserMail(r.Context(), made.ID, mail)
	}
	switch {
	case errors.Is(err, store.ErrTaken):
		h.usersAnswer(w, r, user, http.StatusBadRequest, "Username is already in use.", back)
	case err != nil:
		h.fail(w, r, err)
	default:
		web.Note(r.Context(), slog.Int64("made_user", made.ID), slog.String("role", role))
		h.usersAnswer(w, r, user, http.StatusOK, "Successfully created the account "+signIn+". The password must be changed at the first sign-in.", nil)
	}
}

// changeUser handles the buttons of a user's row: set a password, reset
// the second factor, disable, enable, unlink, and relink.
func (h *Handler) changeUser(w http.ResponseWriter, r *http.Request, user store.User) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	target, found := store.User{}, store.ErrNotFound
	if err == nil {
		target, found = h.store.User(ctx, id)
	}
	if errors.Is(found, store.ErrNotFound) {
		h.usersAnswer(w, r, user, http.StatusNotFound, "User not found.", nil)
		return
	}
	if found != nil {
		h.fail(w, r, found)
		return
	}
	action := r.PostFormValue("action")
	web.Note(ctx, slog.Int64("changed_user", id), slog.String("change", action))
	problem, done := "", ""
	switch action {
	case "edit":
		var problems, changes []string
		if problems, changes, err = h.editUser(r, user, target); err != nil {
			break
		}
		// A single notice lists what was rejected, then what was changed.
		switch {
		case len(problems) > 0:
			problem = strings.Join(append(problems, changes...), "\n")
		case len(changes) > 0:
			done = strings.Join(changes, "\n")
		default:
			done = "No changes to save."
		}
	case "password":
		var stored string
		if target.Source != store.SourceLocal {
			problem = "The password of this account is managed by the directory."
		} else if stored, problem, err = h.givenPassword(r.PostFormValue("password")); err == nil && problem == "" {
			// The Administrator's own session is kept; every other session
			// of the account is ended.
			err = h.store.SetUserPassword(ctx, id, stored, true, web.Cookie(r, sessionCookie))
			done = "Successfully set the password of " + target.Name + ". The password must be changed at the next sign-in."
		}
	case "factor-off":
		err = h.store.SetUserTOTP(ctx, id, nil, 0)
		done = "Successfully reset two-factor authentication for " + target.Name + "."
	case "disable", "enable":
		if action == "disable" && id == user.ID {
			problem = "You cannot disable your own account."
		} else {
			err = h.store.SetUserDisabled(ctx, id, action == "disable")
			done = "Successfully " + action + "d the account of " + target.Name + "."
		}
	case "unlink":
		_, err = h.store.UnlinkUser(ctx, id, h.now())
		done = "Successfully unlinked the Entra ID account of " + target.Name + ". It is listed as a separate user with no sites assigned."
	case "relink":
		var linked bool
		_, linked, err = h.store.RelinkUser(ctx, id)
		web.Note(ctx, slog.Bool("linked", linked))
		done = "Successfully linked the accounts of " + target.Name + "."
		if !linked {
			problem = "Failed to link the accounts of " + target.Name + ": no account in the other directory matches. The next directory synchronization links the accounts if one matches."
		}
	default:
		problem = "Unknown action."
	}
	switch {
	case errors.Is(err, store.ErrLastAdministrator):
		problem, err = "Failed to change the account of "+target.Name+": at least one enabled local Administrator is required.", nil
	case errors.Is(err, store.ErrNotLinked):
		problem, err = target.Name+" has no account to "+action+".", nil
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if problem != "" {
		h.usersAnswer(w, r, user, http.StatusBadRequest, problem, nil)
		return
	}
	h.usersAnswer(w, r, user, http.StatusOK, done, nil)
}
