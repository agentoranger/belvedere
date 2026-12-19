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

// directories is the number of sources that are directories, which list
// people: Entra ID and Active Directory.
const directories = 2

// The two roles.
const (
	RoleAdministrator = "administrator"
	RoleHost          = "host"
)

// ErrLastAdministrator is returned for a change that would leave no enabled
// local Administrator: that account is the way in when every other source
// fails.
var ErrLastAdministrator = errors.New("the last local Administrator cannot be disabled, demoted or removed")

// ErrTaken is returned for a local account whose name is already in use.
var ErrTaken = errors.New("that name is taken")

// User is someone who may sign in to the staff pages.
type User struct {
	ID      int64
	Source  string
	Subject string
	Name    string
	// Identities are the person's identities in the directories that list
	// them. A local account has none. Source and Subject are those of one
	// of them: the identity the row was created with, for as long as the
	// row has it.
	Identities []Identity
	// SignIn is the name a directory user signs in with: the Active
	// Directory name if they have one, because that is the name entered with
	// a password here. A local account has no sign-in name apart from its
	// subject.
	SignIn string
	// Via is the source the session was signed in through, for a user
	// returned by a session lookup.
	Via string
	// Role is the role of the account. For a local account it is what an
	// Administrator selected. For a directory's person it is what a
	// directory said last, at a sign-in or in the list of a sync. A user
	// returned by a session lookup has the role of that session's sign-in.
	Role string
	// Mail is the address that messages for the person are sent to: the
	// directory's address for a directory user, and the address an
	// Administrator entered for a local account. Empty if there is none.
	Mail string
	// A disabled account cannot sign in anywhere, and its sessions end
	// immediately.
	Disabled bool
	// Password is a local account's password in its stored form.
	Password string
	// MustChange marks a password that was assigned to the account, not
	// chosen by its user.
	MustChange bool
	// TOTPKey is the key of the second factor, if the account has one, and
	// TOTPStep is the time step of the last accepted code.
	TOTPKey  []byte
	TOTPStep int64
	// Sites are a Host's sites. An Administrator has access to every site,
	// and none are listed.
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

// SignsInWithAPassword reports whether the current session's password was
// checked here or by the directory, not by Entra ID. A person in both
// directories typed a password for the directory sign-in and none for the
// Entra ID sign-in.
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
	// The identities are sorted by source name, which puts Active Directory
	// (ldap) first.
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
	return scanUser(s.read.QueryRowContext(ctx, "SELECT "+userColumns+" FROM user u WHERE u.id = ?", id))
}

// UserBySubject returns the user that a source identifies by subject.
func (s *Store) UserBySubject(ctx context.Context, source, subject string) (User, error) {
	return scanUser(s.read.QueryRowContext(ctx,
		"SELECT "+userColumns+" FROM user u WHERE u.source = ? AND u.subject = ?", source, subject))
}

// contains is the SQL function that reports whether a text contains a
// search text given in lower case, ignoring case as strings.ToLower does.
// SQLite's own LIKE and lower() fold only ASCII letters, so they would not
// find "Émile" by "émile".
const contains = "contains_folded"

func init() {
	sqlite.MustRegisterDeterministicScalarFunction(contains, 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		text, _ := args[0].(string)
		find, _ := args[1].(string)
		return strings.Contains(strings.ToLower(text), find), nil
	})
}

// Users returns the users a search finds, local accounts first, sorted by
// name, and at most most of them; a most of 0 has no limit. A search finds
// the users whose name, email address, or a sign-in name or user principal
// name of one of their identities contains its text, ignoring case, and an
// empty search finds everyone. Only a local account's subject is a sign-in
// name: a directory account's subject is the directory's own identifier,
// which no page shows, so a search finds nobody by it.
func (s *Store) Users(ctx context.Context, find string, most int) ([]User, error) {
	rows, err := s.read.QueryContext(ctx, usersQuery, strings.ToLower(find), cmp.Or(most, -1))
	return collect(rows, err, scanUser)
}

// usersOrder is the order of the Users page.
const usersOrder = `ORDER BY u.source <> 'local', u.name COLLATE NOCASE, u.id`

// usersQuery is the statement of Users. Its inner statement chooses the
// page's accounts from their rows alone, and only those accounts read their
// sites and identities. SQLite computes a row's columns before it sorts, and
// with a limit it skips only a row that sorts after a full page: a statement
// that sorted the columns as well read the sites and identities of each
// account that entered the page on the way, several times the page where
// the accounts were created in another order than their names, as a sync
// creates them. The outer sort orders the page alone.
const usersQuery = "SELECT " + userColumns + ` FROM (SELECT u.id FROM user u
		WHERE ?1 = '' OR ` + contains + `(u.name, ?1) OR ` + contains + `(u.mail, ?1)
			OR (u.source = 'local' AND ` + contains + `(u.subject, ?1))
			OR EXISTS (SELECT 1 FROM user_identity i WHERE i.user_id = u.id
				AND (` + contains + `(i.sign_in, ?1) OR ` + contains + `(i.upn, ?1)))
		` + usersOrder + ` LIMIT ?2) p
	JOIN user u ON u.id = p.id ` + usersOrder

// CreateLocalUser creates a local account with a password that must be
// changed at the first sign-in, and returns the account's ID. The sign-in
// name is stored in lower case, and mail is the account's email address or
// empty. The account is one statement, so a failure leaves no account whose
// name a second try would find taken.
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

// HasUsers reports whether the database has any user. A start asks this
// before it hashes the first account's password, which is slow by design.
func (s *Store) HasUsers(ctx context.Context) (bool, error) {
	var some bool
	if err := s.read.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user)`).Scan(&some); err != nil {
		return false, fmt.Errorf("users: %w", err)
	}
	return some, nil
}

// EnsureFirstUser creates the first account in a database that has no
// users, and reports whether it did.
func (s *Store) EnsureFirstUser(ctx context.Context, subject, password string, now time.Time) (bool, error) {
	n, err := changed(s.write.ExecContext(ctx, `INSERT INTO user (source, subject, name, role, password, must_change, created_at)
		SELECT 'local', ?, 'Administrator', 'administrator', ?, 1, ? WHERE NOT EXISTS (SELECT 1 FROM user)`,
		subject, password, formatTime(now)))
	if err != nil {
		return false, fmt.Errorf("first user: %w", err)
	}
	return n == 1, nil
}

// ResetFirstUser restores the first account to its state on a fresh
// install: enabled, an Administrator, with the given password (which must be
// changed) and no second factor. Its sessions end. It is the recovery path
// for an operator with root access to the container.
func (s *Store) ResetFirstUser(ctx context.Context, subject, password string, now time.Time) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO user (source, subject, name, role, password, must_change, created_at)
			VALUES ('local', ?, 'Administrator', 'administrator', ?, 1, ?)
			ON CONFLICT (source, subject) DO UPDATE SET role = 'administrator', disabled = 0,
				password = excluded.password, must_change = 1, totp_key = NULL, totp_step = 0`,
			subject, password, formatTime(now))
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM admin_session WHERE user_id =
			(SELECT id FROM user WHERE source = 'local' AND subject = ?)`, subject)
		return err
	})
}

// SeeSourceUser records a sign-in through Entra ID or the directory. place
// finds or creates the person's row, and its names and role are updated
// from the source at every sign-in. The sites and the second factor belong
// to this application and are kept. moved says which other rows the sign-in
// changed.
func (s *Store) SeeSourceUser(ctx context.Context, source, subject string, said Listed, now time.Time) (user User, moved Moved, err error) {
	var id int64
	err = s.tx(ctx, func(tx *sql.Tx) (err error) {
		if id, moved, err = place(ctx, tx, source, subject, said, now); err != nil {
			return err
		}
		// The user is read before anyone else writes, so the role is the
		// one that this sign-in was given, whoever signs in next.
		user, err = scanUser(tx.QueryRowContext(ctx, "SELECT "+userColumns+" FROM user u WHERE u.id = ?", id))
		return err
	})
	if err != nil {
		return User{}, Moved{}, fmt.Errorf("see user: %w", err)
	}
	return user, moved, nil
}

// localAdministrator is the condition on an account that can always sign
// in and change every setting: an enabled local Administrator.
const localAdministrator = `source = 'local' AND role = 'administrator' AND disabled = 0`

// guardLastAdministrator fails a transaction that leaves no enabled local
// Administrator.
func guardLastAdministrator(ctx context.Context, tx *sql.Tx) error {
	var left int
	err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM user WHERE `+localAdministrator).Scan(&left)
	if err == nil && left == 0 {
		return ErrLastAdministrator
	}
	return err
}

// SetUserRole sets a local account's role. For any other account the role
// comes from its source.
func (s *Store) SetUserRole(ctx context.Context, id int64, role string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n, err := changed(tx.ExecContext(ctx, "UPDATE user SET role = ? WHERE source = 'local' AND id = ?", role, id))
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return guardLastAdministrator(ctx, tx)
	})
}

// SetUserMail stores the email address of a local account, or clears it.
// For any other account the address comes from the directory.
func (s *Store) SetUserMail(ctx context.Context, id int64, mail string) error {
	n, err := changed(s.write.ExecContext(ctx, "UPDATE user SET mail = ? WHERE source = 'local' AND id = ?", mail, id))
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetUserDisabled disables or enables a user. A disabled user's sessions
// end.
func (s *Store) SetUserDisabled(ctx context.Context, id int64, disabled bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n, err := changed(tx.ExecContext(ctx, "UPDATE user SET disabled = ? WHERE id = ?", disabled, id))
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		if disabled {
			if _, err := tx.ExecContext(ctx, "DELETE FROM admin_session WHERE user_id = ?", id); err != nil {
				return err
			}
		}
		return guardLastAdministrator(ctx, tx)
	})
}

// SetUserPassword stores a local account's new password. given marks a
// password that an Administrator assigned, which the account must change.
// In either case every other session of the account ends.
func (s *Store) SetUserPassword(ctx context.Context, id int64, password string, given bool, keepSession string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		n, err := changed(tx.ExecContext(ctx, "UPDATE user SET password = ?, must_change = ? WHERE source = 'local' AND id = ?",
			password, given, id))
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM admin_session WHERE user_id = ? AND id_hash <> ?", id, hashSecret(keepSession))
		return err
	})
}

// SetUserTOTP turns an account's second factor on, with a key and the step
// of the code that confirmed it, or off, with a nil key.
func (s *Store) SetUserTOTP(ctx context.Context, id int64, key []byte, step int64) error {
	n, err := changed(s.write.ExecContext(ctx, "UPDATE user SET totp_key = ?, totp_step = ? WHERE id = ?", key, step, id))
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UseTOTPStep records the step of an accepted code, unless a code of that
// step or a later one was accepted in the meantime. It reports whether this
// code was recorded, which means it is valid.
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
// an assigned password that they did not choose. The default_password alert
// reports this condition.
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

// CreateSession signs a user in and returns the session id; only its hash is
// stored. The session stores the source the user signed in through, which
// is the user's Via, and for a directory's person the role that this
// sign-in was given. A person in both directories can have a different
// role in each. What a session may do must not change because the same
// person, or a row that was wrongly joined with theirs, signs in through
// the other directory. A local account's role is the account's own, so its
// session stores none. Every sign-in sets Via: a session that stores no
// source is not found again.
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
		_, err := tx.ExecContext(ctx, "UPDATE user SET seen_at = ? WHERE id = ?", formatTime(now), user.ID)
		return err
	})
	if err != nil {
		return "", fmt.Errorf("create session: %w", err)
	}
	return id, nil
}

// seenEvery is the precision with which a session's last use is stored: a
// request within this interval of the last stored time is not written, so
// that loading a staff page is a read and not a durable write on the single
// write connection.
const seenEvery = time.Minute

// Session returns the user a session belongs to, in their current state
// and with the role of the session's own sign-in, and marks the session as
// used. For a session that is unknown, idle for longer than SessionIdle,
// older than SessionAbsolute, or owned by a disabled user, it returns
// ErrNotFound.
func (s *Store) Session(ctx context.Context, id string, now time.Time) (User, error) {
	return s.session(ctx, id, now, true)
}

// Watching returns the user as Session does, but does not mark the session
// as used: a page that refreshes itself is not a person using it, and a
// session that nobody uses ends once it has been idle long enough.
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
	err := s.read.QueryRowContext(ctx, `SELECT user_id, last_seen_at, source, role FROM admin_session
		WHERE id_hash = ? AND last_seen_at > ? AND created_at > ?`,
		hash, formatTime(now.Add(-SessionIdle)), formatTime(now.Add(-SessionAbsolute))).Scan(&user, &seen, &via, &role)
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
	// A session through a directory acts for the row only while the row
	// has an account in that directory. A sign-in that was on its way when
	// its account was unlinked from the row gets no session for it.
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

// ExpireSessions deletes every session that has expired.
func (s *Store) ExpireSessions(ctx context.Context, now time.Time) error {
	_, err := s.write.ExecContext(ctx, `DELETE FROM admin_session WHERE last_seen_at <= ? OR created_at <= ?`,
		formatTime(now.Add(-SessionIdle)), formatTime(now.Add(-SessionAbsolute)))
	return err
}

// Listed is what a source reports about a person: their display name, their
// sign-in name, the role the source gives them, and the three values that
// link a person's directories: the security identifier of their Active
// Directory account, their user principal name and their email address. A
// source that does not provide one of these values leaves it empty.
type Listed struct {
	Name, SignIn, Role string
	UPN, SID           string
	Mail               string
	// Was is the subject an earlier version used for the person at this
	// source, if the source still reports it. The identity stored under it
	// belongs to this person, and is moved to the current subject.
	Was string
	// sharedUPN and sharedMail mark a user principal name or an email
	// address that the list this person came in gives to a second person as
	// well, in the way that samePerson describes. Such a value links
	// nobody, whichever of the two the sync comes to first.
	sharedUPN, sharedMail bool
	// whole marks a person from a directory's list, which states the user
	// principal name and the email address of every account. One that it
	// leaves empty is one that the account does not have.
	whole bool
}

// markShared marks every person as one of a directory's list (whole), and
// marks the names that the list gives to more than one of them.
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

// KnowSourceUsers adds the people a source lists before they first sign in,
// so that the Users page shows who can sign in, and an Administrator can
// assign a Host's sites in advance. people maps each person's subject to
// what the source reports about them, and place finds or creates each row.
//
// Everyone listed takes names and role from the list, also a person who has
// signed in: the role on the row is what a directory said last, in a list
// or at a sign-in. An open session is not changed by it, because a session
// has the role of its own sign-in.
//
// A person who is no longer listed, has never signed in and is not disabled
// loses that identity, and is deleted if it was their last one.
//
// joined counts the rows removed because the list showed that two rows were
// the same person, and unlinked the accounts that left a row because it
// showed that the two accounts in it were not.
func (s *Store) KnowSourceUsers(ctx context.Context, source string, people map[string]Listed, now time.Time) (joined, unlinked int, err error) {
	// The marks are made on a copy: the list is the caller's.
	people = maps.Clone(people)
	markShared(people)
	err = s.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT i.user_id, i.subject FROM user_identity i JOIN user u ON u.id = i.user_id
			WHERE i.source = ? AND u.seen_at IS NULL AND u.disabled = 0`, source)
		if err != nil {
			return err
		}
		type identity struct {
			user    int64
			subject string
		}
		var gone []identity
		for rows.Next() {
			var one identity
			if err := rows.Scan(&one.user, &one.subject); err != nil {
				rows.Close()
				return err
			}
			if _, listed := people[one.subject]; !listed {
				gone = append(gone, one)
			}
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return err
		}
		for _, one := range gone {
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
		// Process the subjects in sorted order, so that a directory sync
		// produces the same rows whatever order the list arrived in.
		for _, subject := range slices.Sorted(maps.Keys(people)) {
			_, moved, err := place(ctx, tx, source, subject, people[subject], now)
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
	return joined, unlinked, err
}
