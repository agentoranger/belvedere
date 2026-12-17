package store

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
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

// ErrNotLinked is returned for an unlink of a person who has no accounts
// that can be unlinked, and for a relink of a person who has no unlinked
// account.
var ErrNotLinked = errors.New("the person has no such account")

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
	// Role is the role of the account: what an Administrator selected for a
	// local account, and what a directory gave its person at their last
	// sign-in, or lists them with before the first one. A user returned by
	// a session lookup has the role of that session's sign-in.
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

// Linked reports whether an Administrator can unlink the person's Entra ID
// account: the person has an account in each directory, and it is not a
// security identifier that links the two. Accounts with the same security
// identifier are one Active Directory account, which nothing separates.
func (u User) Linked() bool {
	if len(u.Identities) < 2 {
		return false
	}
	// The identities are sorted by source, so the first and the last are
	// the person's account in each directory.
	first, last := u.Identities[0], u.Identities[len(u.Identities)-1]
	return first.Source != last.Source && (first.SID == "" || first.SID != last.SID)
}

// Unlinked reports whether the person is an account that an Administrator
// unlinked from another person, which can be relinked.
func (u User) Unlinked() bool {
	return slices.ContainsFunc(u.Identities, func(id Identity) bool { return id.Unlinked })
}

// Is reports whether a directory lists the person under the given subject.
func (u User) Is(source, subject string) bool {
	return slices.ContainsFunc(u.Identities, func(id Identity) bool { return id.Source == source && id.Subject == subject })
}

const userColumns = `u.id, u.source, u.subject, u.name, u.role, u.disabled, u.password, u.must_change,
	u.totp_key, u.totp_step, u.seen_at, u.mail,
	(SELECT group_concat(site, ',') FROM (SELECT site FROM user_site WHERE user_id = u.id ORDER BY site)),
	(SELECT group_concat(source || char(31) || subject || char(31) || sign_in || char(31) || upn
			|| char(31) || sid || char(31) || unlinked, char(30))
		FROM (SELECT source, subject, sign_in, upn, sid, unlinked FROM user_identity WHERE user_id = u.id ORDER BY source, subject))`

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

// Users returns all users, local accounts first, sorted by name.
func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.read.QueryContext(ctx, "SELECT "+userColumns+` FROM user u
		ORDER BY u.source <> 'local', u.name COLLATE NOCASE, u.id`)
	return collect(rows, err, scanUser)
}

// CreateLocalUser creates a local account with a password that must be
// changed at the first sign-in. The sign-in name is stored in lower case.
func (s *Store) CreateLocalUser(ctx context.Context, subject, name, role, password string, now time.Time) (User, error) {
	subject = strings.ToLower(subject)
	result, err := s.write.ExecContext(ctx, `INSERT INTO user (source, subject, name, role, password, must_change, created_at)
		VALUES ('local', ?, ?, ?, ?, 1, ?) ON CONFLICT (source, subject) DO NOTHING`,
		subject, name, role, password, formatTime(now))
	if err != nil {
		return User{}, fmt.Errorf("create user: %w", err)
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return User{}, ErrTaken
	}
	return s.UserBySubject(ctx, SourceLocal, subject)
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
	result, err := s.write.ExecContext(ctx, `INSERT INTO user (source, subject, name, role, password, must_change, created_at)
		SELECT 'local', ?, 'Administrator', 'administrator', ?, 1, ? WHERE NOT EXISTS (SELECT 1 FROM user)`,
		subject, password, formatTime(now))
	if err != nil {
		return false, fmt.Errorf("first user: %w", err)
	}
	n, _ := result.RowsAffected()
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

// SeeSourceUser records a sign-in through Entra ID or the directory. The
// person's row is found or created as place does it, and its names and role
// are updated from the source at every sign-in. The sites and the second
// factor belong to this application and are kept. moved says which other
// rows the sign-in changed: the row that was removed if it showed that two
// rows were the same person, and the row that the account left if it
// showed that the two accounts in it were not.
func (s *Store) SeeSourceUser(ctx context.Context, source, subject string, said Listed, now time.Time) (user User, moved Moved, err error) {
	var id int64
	err = s.tx(ctx, func(tx *sql.Tx) (err error) {
		if id, moved, err = place(ctx, tx, source, subject, said, now); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, "UPDATE user SET name = ?, role = ? WHERE id = ?", said.Name, said.Role, id); err != nil {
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

// UnlinkUser gives the Entra ID account of a person in both directories a
// row of its own, as unlink does it, and marks the account so that no name
// links it again. It returns the new row. It is how an Administrator
// corrects a link that a name made between the accounts of two people, or
// keeps two accounts of one person apart. Two accounts with the same
// security identifier are not unlinked.
func (s *Store) UnlinkUser(ctx context.Context, id int64, now time.Time) (made int64, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var same bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM user_identity a JOIN user_identity b ON b.user_id = a.user_id
			WHERE a.user_id = ? AND a.source = 'oidc' AND b.source <> 'oidc' AND a.sid <> '' AND a.sid = b.sid)`, id).Scan(&same)
		if err != nil {
			return err
		}
		if same {
			return ErrNotLinked
		}
		if made, err = unlink(ctx, tx, id, now); errors.Is(err, ErrNotFound) {
			return ErrNotLinked
		} else if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE user_identity SET unlinked = 1 WHERE user_id = ?", made)
		return err
	})
	return made, err
}

// RelinkUser removes the mark of an account that an Administrator unlinked,
// and links the account at once to the person in the other directory that
// its stored names match, as place does it. It returns the row that the
// account is in afterwards, and whether it was linked. An account that
// matches nobody now is linked by a later sign-in or sync that finds a
// match.
func (s *Store) RelinkUser(ctx context.Context, id int64) (row int64, linked bool, err error) {
	err = s.tx(ctx, func(tx *sql.Tx) error {
		var source, subject string
		var by names
		err := tx.QueryRowContext(ctx, "SELECT source, subject, upn, mail, sid FROM user_identity WHERE user_id = ? AND unlinked <> 0",
			id).Scan(&source, &subject, &by.upn, &by.mail, &by.sid)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotLinked
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE user_identity SET unlinked = 0 WHERE user_id = ?", id); err != nil {
			return err
		}
		other, err := samePerson(ctx, tx, source, subject, id, by)
		if row = id; err != nil || other == 0 {
			return err
		}
		linked = true
		row, _, err = join(ctx, tx, id, other)
		return err
	})
	return row, linked, err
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

// change runs one UPDATE on a user, followed by guardLastAdministrator.
func (s *Store) change(ctx context.Context, id int64, statement string, args ...any) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, statement, append(args, id)...)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return guardLastAdministrator(ctx, tx)
	})
}

// SetUserRole sets a local account's role. For any other account the role
// comes from its source.
func (s *Store) SetUserRole(ctx context.Context, id int64, role string) error {
	return s.change(ctx, id, "UPDATE user SET role = ? WHERE source = 'local' AND id = ?", role)
}

// SetUserMail stores the email address of a local account, or clears it.
// For any other account the address comes from the directory.
func (s *Store) SetUserMail(ctx context.Context, id int64, mail string) error {
	result, err := s.write.ExecContext(ctx, "UPDATE user SET mail = ? WHERE source = 'local' AND id = ?", mail, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// SetUserDisabled disables or enables a user. A disabled user's sessions
// end.
func (s *Store) SetUserDisabled(ctx context.Context, id int64, disabled bool) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, "UPDATE user SET disabled = ? WHERE id = ?", disabled, id)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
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
		result, err := tx.ExecContext(ctx, "UPDATE user SET password = ?, must_change = ? WHERE source = 'local' AND id = ?",
			password, given, id)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM admin_session WHERE user_id = ? AND id_hash <> ?", id, hashSecret(keepSession))
		return err
	})
}

// SetUserTOTP turns an account's second factor on, with a key and the step
// of the code that confirmed it, or off, with a nil key.
func (s *Store) SetUserTOTP(ctx context.Context, id int64, key []byte, step int64) error {
	// This does not go through change: a second factor does not change who
	// is an Administrator, so guardLastAdministrator does not apply.
	result, err := s.write.ExecContext(ctx, "UPDATE user SET totp_key = ?, totp_step = ? WHERE id = ?", key, step, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UseTOTPStep records the step of an accepted code, unless a code of that
// step or a later one was accepted in the meantime. It reports whether this
// code was recorded, which means it is valid.
func (s *Store) UseTOTPStep(ctx context.Context, id, step int64) (bool, error) {
	result, err := s.write.ExecContext(ctx, "UPDATE user SET totp_step = ? WHERE id = ? AND totp_step < ?", step, id, step)
	if err != nil {
		return false, err
	}
	n, _ := result.RowsAffected()
	return n == 1, nil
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
// role in each, and what a session may do must not change because the same
// person, or a row that was wrongly joined with theirs, signs in through
// the other directory. A local account's role is the account's own, so its
// session stores none.
func (s *Store) CreateSession(ctx context.Context, user User, now time.Time) (string, error) {
	id := rand.Text() + rand.Text()
	role := user.Role
	if cmp.Or(user.Via, user.Source) == SourceLocal {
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
		WHERE id_hash = ? AND last_seen_at > ? AND created_at > ? AND user_id IS NOT NULL`,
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
	u.Via, u.Role = cmp.Or(via, u.Source), cmp.Or(role, u.Role)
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

// markShared marks the people of a directory's list as that, and the names
// that the list gives to more than one of them.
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
// what the source reports about them, and each person is found or created
// as place does it. A person who has never signed in takes names and role
// from the list. A person who has signed in keeps everything except the
// names: the role is set by the source at sign-in. A person known only from
// such a list, who has never signed in, is not disabled and is no longer
// listed, loses that identity, and is deleted if it was their last one. An
// account that an Administrator unlinked is kept like a disabled one: it
// holds a decision that must not be lost if the account is listed again.
// joined counts the rows removed because the list showed that two rows were
// the same person, and unlinked the accounts that left a row because it
// showed that the two accounts in it were not.
func (s *Store) KnowSourceUsers(ctx context.Context, source string, people map[string]Listed, now time.Time) (joined, unlinked int, err error) {
	// The marks are made on a copy: the list is the caller's.
	people = maps.Clone(people)
	markShared(people)
	err = s.tx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `SELECT i.user_id, i.subject FROM user_identity i JOIN user u ON u.id = i.user_id
			WHERE i.source = ? AND u.seen_at IS NULL AND u.disabled = 0 AND i.unlinked = 0`, source)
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
			listed := people[subject]
			id, moved, err := place(ctx, tx, source, subject, listed, now)
			if err != nil {
				return err
			}
			if moved.Joined != 0 {
				joined++
			}
			if moved.Unlinked != 0 {
				unlinked++
			}
			if _, err := tx.ExecContext(ctx, `UPDATE user SET name = ?, role = CASE WHEN seen_at IS NULL THEN ? ELSE role END
				WHERE id = ?`, listed.Name, listed.Role, id); err != nil {
				return err
			}
		}
		return nil
	})
	return joined, unlinked, err
}
