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

	"github.com/agentoranger/visitor-kiosk/internal/auth"
	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/visit"
	"github.com/agentoranger/visitor-kiosk/internal/web"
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
	SignIn   string // a local account's sign-in name
	Source   string
	Role     string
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
	SignIn, Name, Role string
}

func (h *Handler) usersData(r *http.Request, self store.User) (usersPage, error) {
	page := usersPage{MinPass: auth.MinPassword, Role: store.RoleHost}
	list, err := h.store.Users(r.Context())
	if err != nil {
		return page, err
	}
	for _, u := range list {
		row := userRow{
			ID: u.ID, Name: u.Name, Source: sourceWords[u.Source], Role: roleWords[u.Role],
			Local: u.Source == store.SourceLocal, Host: !u.Administrator(), Disabled: u.Disabled,
			Given: u.MustChange, Factor: len(u.TOTPKey) != 0, Seen: h.when("", u.SeenAt), Self: u.ID == self.ID,
		}
		if row.Local {
			row.SignIn = u.Subject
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
	h.render(w, r, http.StatusOK, "users", user, page)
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

// changeUsers is the two forms of the users page that are about more than
// one user: the new account, and the Save of the table.
func (h *Handler) changeUsers(w http.ResponseWriter, r *http.Request, user store.User) {
	if r.PostFormValue("action") == "save" {
		h.saveUsers(w, r, user)
		return
	}
	h.createUser(w, r, user)
}

// saveUsers takes the table as it was sent: the role of every local account
// and the sites of every Host, and changes what differs. An account the
// form does not name is left as it is.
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
				problems = append(problems, "The role of "+u.Name+" is given where that account signs in, not here.")
			case roleWords[role] == "":
				problems = append(problems, "Choose a role for "+u.Name+".")
			default:
				err := h.store.SetUserRole(ctx, u.ID, role)
				if errors.Is(err, store.ErrLastAdministrator) {
					problems = append(problems, u.Name+" was not changed: that is the last local Administrator, which is the way in when every other sign-in fails.")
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
		done = append(done, "The sites of "+u.Name+" are saved.")
	}
	if len(problems) == 0 && len(done) == 0 {
		done = []string{"Nothing was changed: the table is as it was."}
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
	back := func(p *usersPage) { p.SignIn, p.Name, p.Role = signIn, name, role }
	problem := ""
	switch {
	case !signInName.MatchString(signIn):
		problem = "The sign-in name takes lower-case letters, digits, dot, hyphen and underscore, 64 at most."
	case !clean || name == "" || utf8.RuneCountInString(name) > 100:
		problem = "The name needs 1 to 100 characters."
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
	switch {
	case errors.Is(err, store.ErrTaken):
		h.usersAnswer(w, r, user, http.StatusBadRequest, "There is a local account with that sign-in name already.", back)
	case err != nil:
		h.fail(w, r, err)
	default:
		web.Note(r.Context(), slog.Int64("made_user", made.ID), slog.String("role", role))
		h.usersAnswer(w, r, user, http.StatusOK, "The account "+signIn+" is made. Its first sign-in has to choose a new password.", nil)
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
		h.usersAnswer(w, r, user, http.StatusNotFound, "There is no user with that number.", nil)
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
			problem = "The password of that account is kept where it signs in, not here."
		} else if stored, problem, err = h.givenPassword(r.PostFormValue("password")); err == nil && problem == "" {
			// The Administrator's own session stays; every other of the
			// account ends.
			err = h.store.SetUserPassword(ctx, id, stored, true, web.Cookie(r, sessionCookie))
			done = "The password of " + target.Name + " is set. The next sign-in has to choose a new one."
		}
	case "factor-off":
		err = h.store.SetUserTOTP(ctx, id, nil, 0)
		done = "The second factor of " + target.Name + " is off."
	case "disable", "enable":
		if action == "disable" && id == user.ID {
			problem = "That is your own account."
		} else {
			err = h.store.SetUserDisabled(ctx, id, action == "disable")
			done = target.Name + " is " + action + "d."
		}
	default:
		problem = "That cannot be done."
	}
	if errors.Is(err, store.ErrLastAdministrator) {
		problem, err = "Nothing was changed: that is the last local Administrator, which is the way in when every other sign-in fails.", nil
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
