package store

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"modernc.org/sqlite"
)

// The sources a user comes from.
const (
	SourceLocal = "local"
	SourceOIDC  = "oidc"
	SourceLDAP  = "ldap"
)

// directories counts the sources that list people: Entra ID and Active
// Directory.
const directories = 2

// The two roles.
const (
	RoleAdministrator = "administrator"
	RoleHost          = "host"
)

// ErrLastAdministrator refuses leaving no enabled local Administrator, the
// way in when every other source fails.
var ErrLastAdministrator = errors.New("the last local Administrator cannot be disabled, demoted or removed")

// ErrEnded refuses a change requested in a session that has ended since.
var ErrEnded = errors.New("the session has ended")

// ErrTaken refuses a local account name already in use.
var ErrTaken = errors.New("that name is taken")

// User is someone who may sign in to the staff pages.
type User struct {
	ID      int64
	Source  string
	Subject string
	Name    string
	// Identities are the person's directory identities (none for a local
	// account). Source and Subject are the one the row was created with,
	// while the row has it.
	Identities []Identity
	// SignIn is the Active Directory name if any, as that is the name typed
	// with a password here.
	SignIn string
	// Via is the source a looked-up session signed in through.
	Via string
	// Role is what an Administrator chose for a local account, else what a
	// directory said last; a looked-up session has its own sign-in's role.
	Role string
	// Mail is where messages for the person go: the directory's address,
	// or the one entered for a local account.
	Mail string
	// A disabled account cannot sign in and its sessions end at once.
	Disabled bool
	// Password is a local account's password in its stored form.
	Password string
	// MustChange marks a password assigned, not chosen by the user.
	MustChange bool
	// TOTPKey is the second factor's key, if any; TOTPStep is the time
	// step of the last accepted code.
	TOTPKey  []byte
	TOTPStep int64
	// Sites are a Host's sites; an Administrator's are not listed.
	Sites  []string
	SeenAt time.Time
}

// Administrator reports whether the user has access to everything.
func (u User) Administrator() bool {
	return u.Role == RoleAdministrator
}

// Allows reports whether the user has access to a site's visits.
func (u User) Allows(site string) bool {
	return u.Administrator() || slices.Contains(u.Sites, site)
}

// SignsInWithAPassword reports whether the session's password was checked
// here or by the directory, not by Entra ID.
func (u User) SignsInWithAPassword() bool {
	via := cmp.Or(u.Via, u.Source)
	return via == SourceLocal || via == SourceLDAP
}

// Is reports whether a directory lists the person under the given subject.
func (u User) Is(source, subject string) bool {
	return slices.ContainsFunc(u.Identities, func(id Identity) bool { return id.Source == source && id.Subject == subject })
}

const userColumns = `u.id, u.source, u.subject, u.name, u.role, u.disabled, u.password, u.must_change,
	u.totp_key, u.totp_step, u.seen_at, u.mail,
	(SELECT group_concat(site, ',') FROM (SELECT site FROM user_site WHERE user_id = u.id ORDER BY site)),
	(SELECT group_concat(source || char(31) || subject || char(31) || sign_in || char(31) || upn || char(31) || sid, char(30))
		FROM (SELECT source, subject, sign_in, upn, sid FROM user_identity WHERE user_id = u.id ORDER BY source, subject))`

func scanUser(row scanner) (User, error) {
	var (
		u               User
		password, sites sql.NullString
		seen, known     sql.NullString
	)
	err := row.Scan(&u.ID, &u.Source, &u.Subject, &u.Name, &u.Role, &u.Disabled, &password, &u.MustChange,
		&u.TOTPKey, &u.TOTPStep, &seen, &u.Mail, &sites, &known)
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotFound
	}
	if err != nil {
		return u, err
	}
	u.Password = password.String
	// Sorted by source, Active Directory (ldap) comes first.
	if u.Identities = identities(known.String); len(u.Identities) > 0 {
		u.SignIn = u.Identities[0].SignIn
	}
	if sites.String != "" {
		u.Sites = strings.Split(sites.String, ",")
	}
	if seen.Valid {
		if u.SeenAt, err = parseTime(seen.String); err != nil {
			return u, err
		}
	}
	return u, nil
}

// User returns one user.
func (s *Store) User(ctx context.Context, id int64) (User, error) {
	return scanUser(s.row(ctx, "SELECT "+userColumns+" FROM user u WHERE u.id = ?", id))
}

// UserBySubject returns the user that a source identifies by subject.
func (s *Store) UserBySubject(ctx context.Context, source, subject string) (User, error) {
	return scanUser(s.read.QueryRowContext(ctx,
		"SELECT "+userColumns+" FROM user u WHERE u.source = ? AND u.subject = ?", source, subject))
}

// contains is an SQL function: whether a text contains a lowercase search,
// folding case as strings.ToLower does. SQLite's LIKE and lower() fold only
// ASCII letters.
const contains = "contains_folded"

func init() {
	sqlite.MustRegisterDeterministicScalarFunction(contains, 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		text, _ := args[0].(string)
		find, _ := args[1].(string)
		return strings.Contains(strings.ToLower(text), find), nil
	})
}

// Users returns at most most (0: no limit) users, local first, by name,
// whose name, email, or an identity's sign-in name or UPN contains find,
// ignoring case; "" finds everyone. A directory subject is never searched:
// no page shows it.
func (s *Store) Users(ctx context.Context, find string, most int) ([]User, error) {
	rows, err := s.read.QueryContext(ctx, usersQuery, strings.ToLower(find), cmp.Or(most, -1))
	return collect(rows, err, scanUser)
}

const usersOrder = `ORDER BY u.source <> 'local', u.name COLLATE NOCASE, u.id`

// usersQuery picks the page's accounts from their rows alone, so only those
// read their sites and identities. SQLite computes columns before sorting,
// so sorting them too read every account that passed through the page,
// several pages' worth when creation order differs from name order, as
// after a sync.
const usersQuery = "SELECT " + userColumns + ` FROM (SELECT u.id FROM user u
		WHERE ?1 = '' OR ` + contains + `(u.name, ?1) OR ` + contains + `(u.mail, ?1)
			OR (u.source = 'local' AND ` + contains + `(u.subject, ?1))
			OR EXISTS (SELECT 1 FROM user_identity i WHERE i.user_id = u.id
				AND (` + contains + `(i.sign_in, ?1) OR ` + contains + `(i.upn, ?1)))
		` + usersOrder + ` LIMIT ?2) p
	JOIN user u ON u.id = p.id ` + usersOrder

// CreateLocalUser creates a local account whose password must be changed
// at first sign-in, with a lowercase sign-in name, and returns its ID. One
// statement, so a failure leaves no name a retry would find taken.
func (s *Store) CreateLocalUser(ctx context.Context, subject, name, role, mail, password string, now time.Time) (int64, error) {
	var id int64
	err := s.write.QueryRowContext(ctx, `INSERT INTO user (source, subject, name, role, mail, password, must_change, created_at)
		VALUES ('local', ?, ?, ?, ?, ?, 1, ?) ON CONFLICT (source, subject) DO NOTHING RETURNING id`,
		strings.ToLower(subject), name, role, mail, password, formatTime(now)).Scan(&id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return 0, ErrTaken
	case err != nil:
		return 0, fmt.Errorf("create user: %w", err)
	}
	return id, nil
}

// HasUsers reports whether there is any user, so a start can skip hashing a
// password for the first one, which is slow by design.
func (s *Store) HasUsers(ctx context.Context) (bool, error) {
	var some bool
	if err := s.read.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user)`).Scan(&some); err != nil {
		return false, fmt.Errorf("users: %w", err)
	}
	return some, nil
}

// EnsureFirstUser creates the first account if there are no users, and
// reports whether it did.
func (s *Store) EnsureFirstUser(ctx context.Context, subject, password string, now time.Time) (bool, error) {
	n, err := changed(s.write.ExecContext(ctx, `INSERT INTO user (source, subject, name, role, password, must_change, created_at)
		SELECT 'local', ?, 'Administrator', 'administrator', ?, 1, ? WHERE NOT EXISTS (SELECT 1 FROM user)`,
		subject, password, formatTime(now)))
	if err != nil {
		return false, fmt.Errorf("first user: %w", err)
	}
	return n == 1, nil
}

// setupUsed is the setting that holds the digest of the setup code used last.
const setupUsed = "setup_used"

// SetUpFirstUser exchanges a setup code, given as its digest, for the first
// account: an enabled Administrator with the password its user chose, no
// second factor and no session. A code that was used already, or that stands
// no longer confirms, is ErrNotFound and changes nothing. Both are asked in
// the transaction, so of several attempts one succeeds, and none that began
// before a newer code was used takes effect after it.
func (s *Store) SetUpFirstUser(ctx context.Context, subject, password, digest string, stands func() bool, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		err := changedOne(tx.ExecContext(ctx, `INSERT INTO setting (key, value) VALUES (?, ?)
			ON CONFLICT (key) DO UPDATE SET value = excluded.value WHERE value <> excluded.value`, setupUsed, digest))
		if err != nil {
			return err
		}
		if !stands() {
			return ErrNotFound
		}
		if err := putFirstUser(ctx, tx, subject, password, now); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM admin_session WHERE user_id =
			(SELECT id FROM user WHERE source = 'local' AND subject = ?)`, subject)
		return err
	})
}

// putFirstUser makes the first account, new or not, an enabled Administrator
// with the password its user chose and no second factor.
func putFirstUser(ctx context.Context, tx *sql.Tx, subject, password string, now time.Time) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO user (source, subject, name, role, password, created_at)
		VALUES ('local', ?, 'Administrator', 'administrator', ?, ?)
		ON CONFLICT (source, subject) DO UPDATE SET role = 'administrator', disabled = 0,
			password = excluded.password, must_change = 0, totp_key = NULL, totp_step = 0`,
		subject, password, formatTime(now))
	return err
}

// SeeSourceUser records a sign-in through Entra ID or the directory,
// updating names and role from the source and keeping sites and second
// factor. moved says which other rows changed.
func (s *Store) SeeSourceUser(ctx context.Context, source, subject string, said Listed, now time.Time) (user User, moved Moved, err error) {
	var id int64
	err = s.compiledTx(ctx, func(tx *compiled) (err error) {
		if id, moved, err = place(ctx, tx, source, subject, said, now); err != nil {
			return err
		}
		// Read in the transaction, so the role is this sign-in's.
		user, err = scanUser(tx.QueryRowContext(ctx, "SELECT "+userColumns+" FROM user u WHERE u.id = ?", id))
		return err
	})
	if err != nil {
		return User{}, Moved{}, fmt.Errorf("see user: %w", err)
	}
	return user, moved, nil
}

const localAdministrator = `source = 'local' AND role = 'administrator' AND disabled = 0`

func guardLastAdministrator(ctx context.Context, tx *sql.Tx) error {
	var left int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user WHERE `+localAdministrator).Scan(&left)
	if err == nil && left == 0 {
		return ErrLastAdministrator
	}
	return err
}

// SetUserRole sets a local account's role; others take it from their
// source.
func (s *Store) SetUserRole(ctx context.Context, id int64, role string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		err := changedOne(tx.ExecContext(ctx, "UPDATE user SET role = ? WHERE source = 'local' AND id = ?", role, id))
		if err != nil {
			return err
		}
		return guardLastAdministrator(ctx, tx)
	})
}

// SetUserMail sets or clears a local account's address; others take it
// from the directory.
func (s *Store) SetUserMail(ctx context.Context, id int64, mail string) error {
	return changedOne(s.write.ExecContext(ctx, "UPDATE user SET mail = ? WHERE source = 'local' AND id = ?", mail, id))
}

// SetUserDisabled disables or enables a user. A disabled user's sessions
// end.
func (s *Store) SetUserDisabled(ctx context.Context, id int64, disabled bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		err := changedOne(tx.ExecContext(ctx, "UPDATE user SET disabled = ? WHERE id = ?", disabled, id))
		if err != nil {
			return err
		}
		if disabled {
			if _, err := tx.ExecContext(ctx, "DELETE FROM admin_session WHERE user_id = ?", id); err != nil {
				return err
			}
		}
		return guardLastAdministrator(ctx, tx)
	})
}

// acting is ErrEnded unless the session in which a change was requested still
// exists. Hashing a password or taking an upload lasts a while, in which a
// setup code may have ended it, and what the recovery set must stay. No
// session, "", stands for the program itself.
func acting(ctx context.Context, tx *sql.Tx, session string) error {
	if session == "" {
		return nil
	}
	var exists bool
	err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM admin_session WHERE id_hash = ?)", hashSecret(session)).Scan(&exists)
	if err == nil && !exists {
		return ErrEnded
	}
	return err
}

// SetUserPassword stores a local account's password; given marks one an
// Administrator assigned, to be changed. Every session of the account ends,
// except the acting one.
func (s *Store) SetUserPassword(ctx context.Context, id int64, password string, given bool, session string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := acting(ctx, tx, session); err != nil {
			return err
		}
		err := changedOne(tx.ExecContext(ctx, "UPDATE user SET password = ?, must_change = ? WHERE source = 'local' AND id = ?", password, given, id))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM admin_session WHERE user_id = ? AND id_hash <> ?", id, hashSecret(session))
		return err
	})
}

// SetUserTOTP turns the second factor on, with a key and the confirming
// code's step, or off with a nil key, in the acting session.
func (s *Store) SetUserTOTP(ctx context.Context, id int64, key []byte, step int64, session string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := acting(ctx, tx, session); err != nil {
			return err
		}
		return changedOne(tx.ExecContext(ctx, "UPDATE user SET totp_key = ?, totp_step = ? WHERE id = ?", key, step, id))
	})
}

// UseTOTPStep records an accepted code's step unless that step or a later
// one was already used, and reports whether it did: only then is the code
// valid.
func (s *Store) UseTOTPStep(ctx context.Context, id, step int64) (bool, error) {
	n, err := changed(s.write.ExecContext(ctx, "UPDATE user SET totp_step = ? WHERE id = ? AND totp_step < ?", step, id, step))
	return n == 1, err
}

// SetUserSites assigns a Host's sites.
func (s *Store) SetUserSites(ctx context.Context, id int64, sites []string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		var exists int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM user WHERE id = ?", id).Scan(&exists); err != nil {
			return err
		}
		if exists == 0 {
			return ErrNotFound
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM user_site WHERE user_id = ?", id); err != nil {
			return err
		}
		for _, site := range sites {
			if _, err := tx.ExecContext(ctx, "INSERT OR IGNORE INTO user_site (user_id, site) VALUES (?, ?)", id, site); err != nil {
				return err
			}
		}
		return nil
	})
}

// GivenPasswords reports whether an enabled local Administrator still has
// an assigned password, for the default_password alert.
func (s *Store) GivenPasswords(ctx context.Context) (bool, error) {
	var n int
	err := s.read.QueryRowContext(ctx, `SELECT COUNT(*) FROM user WHERE `+localAdministrator+` AND must_change = 1`).Scan(&n)
	return n > 0, err
}

// The lifetimes of a session.
const (
	SessionIdle     = 30 * time.Minute
	SessionAbsolute = 8 * time.Hour
)

// CreateSession signs a user in and returns the session id, stored hashed.
// The session keeps Via and, for a directory person, this sign-in's role:
// a person may have a different role in each directory, and signing in
// through the other (or a wrongly joined row) must not change what this
// session may do. Every sign-in sets Via; a session without one is never
// found. A local account must still have the password that was checked, or
// the error is ErrNotFound: a new one has ended every session but its own.
func (s *Store) CreateSession(ctx context.Context, user User, now time.Time) (string, error) {
	id := rand.Text() + rand.Text()
	role := user.Role
	if user.Via == SourceLocal {
		role = ""
	}
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO admin_session (id_hash, user, user_id, source, role, created_at, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, hashSecret(id), user.Name, user.ID, user.Via, role, formatTime(now), formatTime(now)); err != nil {
			return err
		}
		return changedOne(tx.ExecContext(ctx, "UPDATE user SET seen_at = ? WHERE id = ? AND (? <> 'local' OR password = ?)",
			formatTime(now), user.ID, user.Via, user.Password))
	})
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	return id, nil
}

// seenEvery is how precisely a session's last use is stored, so loading a
// staff page is a read, not a durable write on the single write connection.
const seenEvery = time.Minute

// sessionAhead is how far ahead of the clock a session's times may lie. One
// made while the clock was ahead by more would outlive both lifetimes by as
// much once the clock is set right, so it is no session.
const sessionAhead = time.Minute

// Session returns a session's user, current but with the session's role,
// and marks it used. An unknown, idle (SessionIdle), old (SessionAbsolute)
// or disabled user's session is ErrNotFound.
func (s *Store) Session(ctx context.Context, id string, now time.Time) (User, error) {
	return s.session(ctx, id, now, true)
}

// Watching is Session without marking the session used: a self-refreshing
// page is not a person, so an unused session still idles out.
func (s *Store) Watching(ctx context.Context, id string, now time.Time) (User, error) {
	return s.session(ctx, id, now, false)
}

func (s *Store) session(ctx context.Context, id string, now time.Time, used bool) (User, error) {
	if id == "" {
		return User{}, ErrNotFound
	}
	var user int64
	var seen, via, role string
	hash := hashSecret(id)
	ahead := formatTime(now.Add(sessionAhead))
	err := s.row(ctx, `SELECT user_id, last_seen_at, source, role FROM admin_session
		WHERE id_hash = ? AND last_seen_at > ? AND created_at > ? AND last_seen_at <= ? AND created_at <= ?`,
		hash, formatTime(now.Add(-SessionIdle)), formatTime(now.Add(-SessionAbsolute)), ahead, ahead).Scan(&user, &seen, &via, &role)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	if last, err := parseTime(seen); used && (err != nil || now.Sub(last) >= seenEvery) {
		if _, err := s.write.ExecContext(ctx, "UPDATE admin_session SET last_seen_at = ? WHERE id_hash = ?", formatTime(now), hash); err != nil {
			return User{}, err
		}
	}
	u, err := s.User(ctx, user)
	if err != nil {
		return User{}, err
	}
	u.Via, u.Role = via, cmp.Or(role, u.Role)
	// A directory session acts for the row only while the row has an
	// account there, so a sign-in racing an unlink gets nothing.
	has := func(id Identity) bool { return id.Source == u.Via }
	if u.Disabled || u.Via != SourceLocal && !slices.ContainsFunc(u.Identities, has) {
		return User{}, ErrNotFound
	}
	return u, nil
}

// DeleteSession signs a user out.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.write.ExecContext(ctx, "DELETE FROM admin_session WHERE id_hash = ?", hashSecret(id))
	return err
}

// ExpireSessions deletes expired sessions, and those from a time ahead of
// the clock.
func (s *Store) ExpireSessions(ctx context.Context, now time.Time) error {
	ahead := formatTime(now.Add(sessionAhead))
	_, err := s.write.ExecContext(ctx, `DELETE FROM admin_session
		WHERE last_seen_at <= ? OR created_at <= ? OR last_seen_at > ? OR created_at > ?`,
		formatTime(now.Add(-SessionIdle)), formatTime(now.Add(-SessionAbsolute)), ahead, ahead)
	return err
}

// Listed is what a source reports about a person; values it does not
// provide are empty. UPN, SID and Mail link a person's directories.
type Listed struct {
	Name, SignIn, Role string
	UPN, SID           string
	Mail               string
	// Was is a subject the source used earlier for the person; its
	// identity is moved to the current subject.
	Was string
	// sharedUPN and sharedMail mark a value the same list gives a second
	// person too (see samePerson); it links nobody, in either order.
	sharedUPN, sharedMail bool
	// only marks a sync while no other directory has an identity: nobody
	// listed can then be a person known from one.
	only bool
	// whole marks a person from a directory's list, which states every
	// account's UPN and email: an empty one is absent.
	whole bool
}

// markShared marks every person whole and flags names the list gives to
// more than one.
func markShared(people map[string]Listed) {
	upns, mails := map[string]int{}, map[string]int{}
	for _, person := range people {
		if person.UPN != "" {
			upns[strings.ToLower(person.UPN)]++
		}
		if person.Mail != "" {
			mails[strings.ToLower(person.Mail)]++
		}
	}
	for subject, person := range people {
		upn, mail := strings.ToLower(person.UPN), strings.ToLower(person.Mail)
		// The person's own user principal name is not a second account's.
		others := upns[mail]
		if mail == upn {
			others--
		}
		person.sharedUPN, person.sharedMail = upns[upn] > 1, mails[mail] > 1 || others > 0
		person.whole = true
		people[subject] = person
	}
}

// KnowSourceUsers adds the people a source lists (subject to what it says)
// before they sign in, so the Users page shows them and sites can be
// assigned in advance. Everyone listed takes names and role from the list;
// open sessions keep their own role. An unlisted, never signed in, enabled
// person loses that identity, and the row with its last one. joined and
// unlinked count the rows place merged and the accounts it split off.
func (s *Store) KnowSourceUsers(ctx context.Context, source string, people map[string]Listed, now time.Time) (joined, unlinked int, err error) {
	// Marked on a copy: the list is the caller's.
	people = maps.Clone(people)
	markShared(people)
	err = s.compiledTx(ctx, func(tx *compiled) error {
		type identity struct {
			user    int64
			subject string
		}
		rows, err := tx.QueryContext(ctx, `SELECT i.user_id, i.subject FROM user_identity i JOIN user u ON u.id = i.user_id
			WHERE i.source = ? AND u.seen_at IS NULL AND u.disabled = 0`, source)
		unseen, err := collect(rows, err, func(row scanner) (one identity, err error) {
			err = row.Scan(&one.user, &one.subject)
			return one, err
		})
		if err != nil {
			return err
		}
		for _, one := range unseen {
			if _, listed := people[one.subject]; listed {
				continue
			}
			if _, err := tx.ExecContext(ctx, "DELETE FROM user_identity WHERE source = ? AND subject = ?", source, one.subject); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `DELETE FROM user WHERE id = ?1 AND source <> 'local'
				AND NOT EXISTS (SELECT 1 FROM user_identity WHERE user_id = ?1)`, one.user); err != nil {
				return err
			}
			if err := release(ctx, tx, source, one.subject); err != nil {
				return err
			}
		}
		// An installation with one directory asks once, not for each person,
		// whether another directory knows anybody. This sync adds no
		// identity of another one, so the answer holds to its end.
		var others bool
		err = tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM user_identity WHERE source < ?1 OR source > ?1)", source).Scan(&others)
		if err != nil {
			return err
		}
		// Sorted, so a sync gives the same rows in any list order.
		for _, subject := range slices.Sorted(maps.Keys(people)) {
			said := people[subject]
			said.only = !others
			_, moved, err := place(ctx, tx, source, subject, said, now)
			if err != nil {
				return err
			}
			if moved.Joined != 0 {
				joined++
			}
			if moved.Unlinked != 0 {
				unlinked++
			}
		}
		return nil
	})
	if err != nil {
		// Rolled back: nothing was merged or split off.
		return 0, 0, err
	}
	return joined, unlinked, nil
}
