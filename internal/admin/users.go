package admin

import (
	"cmp"
	"errors"
	"log/slog"
	"net/http"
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

// A local account's sign-in name: lower-case letters, digits, dot, hyphen
// and underscore.
var signInName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// The words for a source and a role.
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

// userRow is one user on the users page.
type userRow struct {
	ID       int64
	Name     string
	SignIn   string // the names the account signs in with, where they are not the name it is called by
	Source   string
	Mail     string
	Local    bool
	Host     bool
	Disabled bool
	Given    bool // the password is one the account was given
	Factor   bool
	Seen     string
	Sites    []siteBox
	// SitesLabel is the Host's sites in one line, as the closed list says them.
	SitesLabel string
	Self       bool
}

type usersPage struct {
	Rows    []userRow
	MinPass int
	// The create form, brought back after a refusal.
	SignIn, Name, Role, Mail string
	// Sync is true while a directory is on and can be read.
	Sync bool
}

func (h *Handler) usersData(r *http.Request, self store.User) (usersPage, error) {
	page := usersPage{MinPass: auth.MinPassword, Role: store.RoleHost, Sync: len(h.directories()) > 0}
	list, err := h.store.Users(r.Context())
	if err != nil {
		return page, err
	}
	for _, u := range list {
		row := userRow{
			ID: u.ID, Name: u.Name, Source: sourceWords[u.Source], Mail: u.Mail,
			Local: u.Source == store.SourceLocal, Host: !u.Administrator(), Disabled: u.Disabled,
			Given: u.MustChange, Factor: len(u.TOTPKey) != 0, Seen: h.when("", u.SeenAt), Self: u.ID == self.ID,
		}
		if row.Local {
			row.SignIn = u.Subject
		} else if len(u.Identities) > 0 {
			// A person of two directories is one row that names both.
			var sources, names []string
			for _, id := range u.Identities {
				sources = append(sources, sourceWords[id.Source])
				if id.SignIn != "" && !strings.EqualFold(id.SignIn, u.Name) && !slices.Contains(names, id.SignIn) {
					names = append(names, id.SignIn)
				}
			}
			row.Source, row.SignIn = strings.Join(sources, ", "), strings.Join(names, ", ")
		}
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
			row.SitesLabel = "No site"
		default:
			row.SitesLabel = strings.Join(on, ", ")
		}
		page.Rows = append(page.Rows, row)
	}
	return page, nil
}

func (h *Handler) users(w http.ResponseWriter, r *http.Request, user store.User) {
	page, err := h.usersData(r, user)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.render(w, r, "users", user, page)
}

// usersAnswer answers a change with the users page as it is after it, and
// what the change came to.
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

// givenPassword checks and hashes a password an Administrator gives an
// account, which the account changes at its next sign-in.
func (h *Handler) givenPassword(password string) (stored, problem string, err error) {
	if problem = auth.Acceptable(password); problem != "" {
		return "", problem, nil
	}
	stored, err = h.passwords.Hash(password)
	return stored, "", err
}

// changeUsers is the forms of the users page that are about more than one
// user: the new account, the Save of the table, and the directory's read.
func (h *Handler) changeUsers(w http.ResponseWriter, r *http.Request, user store.User) {
	switch r.PostFormValue("action") {
	case "save":
		h.saveUsers(w, r, user)
	case "sync":
		code, said := h.syncDirectory(w, r)
		h.usersAnswer(w, r, user, code, said, nil)
	default:
		h.createUser(w, r, user)
	}
}

// saveUsers takes the table as it was sent: the role and the address of
// every local account and the sites of every Host, and changes what
// differs. An account the form does not name is left as it is.
func (h *Handler) saveUsers(w http.ResponseWriter, r *http.Request, user store.User) {
	ctx := r.Context()
	list, err := h.store.Users(ctx)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	// An account that becomes an Administrator does so before another stops
	// being one, so that the two can trade places in one step.
	slices.SortStableFunc(list, func(a, b store.User) int {
		return cmp.Compare(r.PostFormValue("role-"+strconv.FormatInt(a.ID, 10)), r.PostFormValue("role-"+strconv.FormatInt(b.ID, 10)))
	})
	var problems, done []string
	for _, u := range list {
		id := strconv.FormatInt(u.ID, 10)
		if role := r.PostFormValue("role-" + id); role != "" && role != u.Role {
			switch {
			case u.Source != store.SourceLocal:
				problems = append(problems, "The role of "+u.Name+" is managed by its sign-in source.")
			case roleWords[role] == "":
				problems = append(problems, "Choose a role for "+u.Name+".")
			default:
				err := h.store.SetUserRole(ctx, u.ID, role)
				if errors.Is(err, store.ErrLastAdministrator) {
					problems = append(problems, u.Name+" was not changed: at least one local Administrator is required.")
					break
				}
				if err != nil {
					h.fail(w, r, err)
					return
				}
				web.Note(ctx, slog.Int64("changed_user", u.ID), slog.String("role", role))
				done = append(done, u.Name+" is now "+article(roleWords[role])+".")
			}
		}
		// A local account's address is an Administrator's to enter; anyone
		// else's is the directory's.
		if sent, named := r.PostForm["mail-"+id]; named && u.Source == store.SourceLocal && strings.TrimSpace(sent[0]) != u.Mail {
			mail, ok := visit.Email(sent[0])
			if !ok && strings.TrimSpace(sent[0]) != "" {
				problems = append(problems, "The email address of "+u.Name+" is not valid.")
			} else {
				if err := h.store.SetUserMail(ctx, u.ID, mail); err != nil {
					h.fail(w, r, err)
					return
				}
				web.Note(ctx, slog.Int64("changed_user", u.ID), slog.Bool("mail", mail != ""))
				done = append(done, "Email saved for "+u.Name+".")
			}
		}
		// The form names every Host whose sites it holds: a Host with no site
		// ticked sends none of them.
		if r.PostFormValue("host-"+id) == "" {
			continue
		}
		var sites []string
		for _, site := range h.settings.Get().Sites {
			if slices.Contains(r.PostForm["site-"+id], site.Code) {
				sites = append(sites, site.Code)
			}
		}
		had := slices.DeleteFunc(slices.Clone(u.Sites), func(code string) bool { _, ok := h.site(code); return !ok })
		if slices.Equal(slices.Sorted(slices.Values(sites)), slices.Sorted(slices.Values(had))) {
			continue
		}
		if err := h.store.SetUserSites(ctx, u.ID, sites); err != nil {
			h.fail(w, r, err)
			return
		}
		web.Note(ctx, slog.Int64("changed_user", u.ID), slog.String("sites", strings.Join(sites, " ")))
		done = append(done, "Sites saved for "+u.Name+".")
	}
	if len(problems) == 0 && len(done) == 0 {
		done = []string{"No changes to save."}
	}
	// One notice says what was refused and, beside it, what was changed.
	code := http.StatusOK
	if len(problems) > 0 {
		code = http.StatusBadRequest
	}
	h.usersAnswer(w, r, user, code, strings.Join(append(problems, done...), " "), nil)
}

// createUser makes a local account.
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
		problem = "The email address is not valid."
	case !signInName.MatchString(signIn):
		problem = "The sign-in name may contain only lowercase letters, digits, dots, hyphens and underscores, up to 64 characters."
	case !clean || name == "" || utf8.RuneCountInString(name) > visit.MaxName:
		problem = "The name must be 1 to 100 characters."
	case roleWords[role] == "":
		problem = "Choose a role."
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
		h.usersAnswer(w, r, user, http.StatusBadRequest, "That sign-in name is already taken.", back)
	case err != nil:
		h.fail(w, r, err)
	default:
		web.Note(r.Context(), slog.Int64("made_user", made.ID), slog.String("role", role))
		h.usersAnswer(w, r, user, http.StatusOK, "Account "+signIn+" created. A new password must be chosen at first sign-in.", nil)
	}
}

// changeUser is the buttons of a user's row: a new password, the second
// factor cleared, disabled and enabled.
func (h *Handler) changeUser(w http.ResponseWriter, r *http.Request, user store.User) {
	ctx := r.Context()
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	target, found := store.User{}, store.ErrNotFound
	if err == nil {
		target, found = h.store.User(ctx, id)
	}
	if errors.Is(found, store.ErrNotFound) {
		h.usersAnswer(w, r, user, http.StatusNotFound, "That user no longer exists.", nil)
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
	case "password":
		var stored string
		if target.Source != store.SourceLocal {
			problem = "That account's password is managed by its sign-in source."
		} else if stored, problem, err = h.givenPassword(r.PostFormValue("password")); err == nil && problem == "" {
			// The Administrator's own session stays; every other of the
			// account ends.
			err = h.store.SetUserPassword(ctx, id, stored, true, web.Cookie(r, sessionCookie))
			done = "Password set for " + target.Name + ". A new one must be chosen at the next sign-in."
		}
	case "factor-off":
		err = h.store.SetUserTOTP(ctx, id, nil, 0)
		done = "Two-factor authentication is off for " + target.Name + "."
	case "disable", "enable":
		if action == "disable" && id == user.ID {
			problem = "You cannot disable your own account."
		} else {
			err = h.store.SetUserDisabled(ctx, id, action == "disable")
			done = target.Name + " is " + action + "d."
		}
	default:
		problem = "Unknown action."
	}
	if errors.Is(err, store.ErrLastAdministrator) {
		problem, err = "Not changed: at least one local Administrator is required.", nil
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

// article puts "a" or "an" before a role.
func article(role string) string {
	if strings.HasPrefix(role, "A") {
		return "an " + role
	}
	return "a " + role
}
