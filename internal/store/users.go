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

// The two roles.
const (
	RoleAdministrator = "administrator"
	RoleHost          = "host"
)

// ErrLastAdministrator is returned for a change that would leave no enabled
// local Administrator: that account is the way in when every source fails.
var ErrLastAdministrator = errors.New("the last local Administrator stays as it is")

// ErrTaken is returned for a local account whose name another one has.
var ErrTaken = errors.New("that name is taken")

// User is someone who may sign in to the staff pages.
type User struct {
	ID      int64
	Source  string
	Subject string
	Name    string
	// Identities are a person's names in the directories that know them. A
	// local account has none. Source and Subject are then the identity the
	// row was made with, which need not be its only one.
	Identities []Identity
	// SignIn is the name a person of a directory signs in with: the one of
	// Active Directory where they have one, since that is the name a password
	// is typed with here. A local account has none beside its subject.
	SignIn string
	// Via is the source a session was signed in through, for a user a session
	// returned.
	Via  string
	Role string
	// Mail is the address a message for the person goes to: the directory's
	// for a person of one, and what an Administrator entered for a local
	// account. Empty where there is none.
	Mail string
	// Disabled accounts sign in nowhere and their sessions end at once.
	Disabled bool
	// Password is a local account's password in its stored form.
	Password string
	// MustChange marks a password the account was given and did not choose.
	MustChange bool
	// TOTPKey is the key of the second factor, when the account has one, and
	// TOTPStep the time step of the last code that was accepted.
	TOTPKey  []byte
	TOTPStep int64
	// Sites are a Host's sites. An Administrator has every site and none
	// listed.
	Sites  []string
	SeenAt time.Time
}

// Administrator reports whether the user reaches everything.
func (u User) Administrator() bool {
	return u.Role == RoleAdministrator
}

// Allows reports whether the user reaches a site's visits.
func (u User) Allows(site string) bool {
	return u.Administrator() || slices.Contains(u.Sites, site)
}

// SignsInWithAPassword reports whether the password of the session at hand
// was checked here or in the directory, and not by Entra ID. A person of
// both directories typed one for the first and none for the second.
func (u User) SignsInWithAPassword() bool {
	via := cmp.Or(u.Via, u.Source)
	return via == SourceLocal || via == SourceLDAP
}

// Is reports whether a directory knows the person by a subject.
func (u User) Is(source, subject string) bool {
	return slices.ContainsFunc(u.Identities, func(id Identity) bool { return id.Source == source && id.Subject == subject })
}

const userColumns = `u.id, u.source, u.subject, u.name, u.role, u.disabled, u.password, u.must_change,
	u.totp_key, u.totp_step, u.seen_at, u.mail,
	(SELECT group_concat(site, ',') FROM (SELECT site FROM user_site WHERE user_id = u.id ORDER BY site)),
	(SELECT group_concat(source || char(31) || subject || char(31) || sign_in || char(31) || upn, char(30))
		FROM (SELECT source, subject, sign_in, upn FROM user_identity WHERE user_id = u.id ORDER BY source, subject))`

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
	// The identities come in the order of their sources' names, which puts
	// Active Directory's first.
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

// UserBySubject returns the user a source knows by a name of its own.
func (s *Store) UserBySubject(ctx context.Context, source, subject string) (User, error) {
	return scanUser(s.read.QueryRowContext(ctx,
		"SELECT "+userColumns+" FROM user u WHERE u.source = ? AND u.subject = ?", source, subject))
}

// Users returns everyone, local accounts first, by name.
func (s *Store) Users(ctx context.Context) ([]User, error) {
	rows, err := s.read.QueryContext(ctx, "SELECT "+userColumns+` FROM user u
		ORDER BY u.source <> 'local', u.name COLLATE NOCASE, u.id`)
	return collect(rows, err, scanUser)
}

// CreateLocalUser makes a local account with a password it has to change at
// its first sign-in. The sign-in name is kept in lower case.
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

// EnsureFirstUser makes the first account in a database that has no user,
// and reports whether it did.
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

// ResetFirstUser puts the first account back as a fresh install has it:
// enabled, an Administrator, with the given password to be changed and no
// second factor. Its sessions end. It is the way back in for an operator
// who is root on the container.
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

// SeeSourceUser records a sign-in through Entra ID or the directory: the
// person's row is found or made as place does it, and its names and role
// follow what the source says each time. The sites and the second factor
// are the app's and stay. joined is the row that went, when the sign-in
// showed that two rows were this one person.
func (s *Store) SeeSourceUser(ctx context.Context, source, subject string, said Listed, now time.Time) (user User, joined int64, err error) {
	var id int64
	err = s.tx(ctx, func(tx *sql.Tx) (err error) {
		if id, joined, err = place(ctx, tx, source, subject, said, now); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, "UPDATE user SET name = ?, role = ? WHERE id = ?", said.Name, said.Role, id)
		return err
	})
	if err != nil {
		return User{}, 0, fmt.Errorf("see user: %w", err)
	}
	user, err = s.User(ctx, id)
	return user, joined, err
}

// localAdministrator is the condition of an account that can always sign
// in and set everything: an enabled local Administrator.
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

// change runs one UPDATE of a user, and the guard after it.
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

// SetUserRole gives a local account a role. The role of anyone else is the
// source's to give.
func (s *Store) SetUserRole(ctx context.Context, id int64, role string) error {
	return s.change(ctx, id, "UPDATE user SET role = ? WHERE source = 'local' AND id = ?", role)
}

// SetUserMail stores the address of a local account, or none. The address
// of anyone else is the directory's to give.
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

// SetUserPassword stores a local account's new password. given marks one an
// Administrator set for the account, which it has to change; every other
// session of the account ends either way.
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
// of the code that proved it, or off, with no key.
func (s *Store) SetUserTOTP(ctx context.Context, id int64, key []byte, step int64) error {
	// Not through change: a second factor does not alter who is an
	// Administrator, so the guard of the last one has no say in it.
	result, err := s.write.ExecContext(ctx, "UPDATE user SET totp_key = ?, totp_step = ? WHERE id = ?", key, step, id)
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UseTOTPStep records the step of a code that was accepted, unless a code
// of that step or a later one was accepted meanwhile. It reports whether
// this code is the one that counts.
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

// GivenPasswords reports whether an enabled local Administrator still has a
// password it was given and did not choose, which is what the
// default_password alert says.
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

// CreateSession signs a user in and returns the session's id, of which only
// the hash is stored. The session keeps the source the user came through,
// which is the user's Via.
func (s *Store) CreateSession(ctx context.Context, user User, now time.Time) (string, error) {
	id := rand.Text() + rand.Text()
	err := s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO admin_session (id_hash, user, user_id, source, created_at, last_seen_at)
			VALUES (?, ?, ?, ?, ?, ?)`, hashSecret(id), user.Name, user.ID, user.Via, formatTime(now), formatTime(now)); err != nil {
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

// seenEvery is how exact a session's last use is kept: a request within
// this long of the last one that was written is not written itself, so
// that a staff page is a read and no durable write on the one writer.
const seenEvery = time.Minute

// Session returns the user a session belongs to, as they are now, and marks
// the session as seen. A session that is unknown, idle for longer than
// SessionIdle, older than SessionAbsolute or a disabled user's is
// ErrNotFound.
func (s *Store) Session(ctx context.Context, id string, now time.Time) (User, error) {
	return s.session(ctx, id, now, true)
}

// Watching returns the user as Session does and leaves the session as it
// was: a page that renews what it shows is nobody using it, and a session
// nobody uses ends when it has been idle for long enough.
func (s *Store) Watching(ctx context.Context, id string, now time.Time) (User, error) {
	return s.session(ctx, id, now, false)
}

func (s *Store) session(ctx context.Context, id string, now time.Time, used bool) (User, error) {
	if id == "" {
		return User{}, ErrNotFound
	}
	var user int64
	var seen, via string
	hash := hashSecret(id)
	err := s.read.QueryRowContext(ctx, `SELECT user_id, last_seen_at, source FROM admin_session
		WHERE id_hash = ? AND last_seen_at > ? AND created_at > ? AND user_id IS NOT NULL`,
		hash, formatTime(now.Add(-SessionIdle)), formatTime(now.Add(-SessionAbsolute))).Scan(&user, &seen, &via)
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
	if err == nil && u.Disabled {
		return User{}, ErrNotFound
	}
	u.Via = cmp.Or(via, u.Source)
	return u, err
}

// DeleteSession signs a user out.
func (s *Store) DeleteSession(ctx context.Context, id string) error {
	_, err := s.write.ExecContext(ctx, "DELETE FROM admin_session WHERE id_hash = ?", hashSecret(id))
	return err
}

// ExpireSessions removes every session that no longer counts.
func (s *Store) ExpireSessions(ctx context.Context, now time.Time) error {
	_, err := s.write.ExecContext(ctx, `DELETE FROM admin_session WHERE last_seen_at <= ? OR created_at <= ?`,
		formatTime(now.Add(-SessionIdle)), formatTime(now.Add(-SessionAbsolute)))
	return err
}

// Listed is what a source says of someone: the name they are called by, the
// name they sign in with, the role it gives them, and the two values that
// tie a person's directories together, their user principal name and the
// security identifier of their account in Active Directory. A source that
// does not say one of the two leaves it empty, and so it does the address a
// message for them goes to.
type Listed struct {
	Name, SignIn, Role string
	UPN, SID           string
	Mail               string
	// Was is the subject an earlier version knew the person by at this
	// source, where the source still says it. The identity the record keeps
	// under it is theirs, and is kept under the subject of now.
	Was string
}

// KnowSourceUsers makes the people a source lists known before they first
// sign in, so that the Users page shows who can, and an Administrator can
// give a Host its sites ahead of time. people maps each one's subject to
// what the source says of them, and each is found or made as place does it.
// Someone who never signed in follows the list in names and role. Someone
// who did keeps everything but the names: a role is the source's to give at
// a sign-in. Someone the record only knew from such a list, who never
// signed in and is listed no longer, loses that identity, and is forgotten
// when it was their last. joined counts the rows that went because the list
// showed two rows to be one person.
func (s *Store) KnowSourceUsers(ctx context.Context, source string, people map[string]Listed, now time.Time) (joined int, err error) {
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
		}
		// In the order of the subjects, so that a read comes to the same rows
		// however the list was handed over.
		for _, subject := range slices.Sorted(maps.Keys(people)) {
			listed := people[subject]
			id, went, err := place(ctx, tx, source, subject, listed, now)
			if err != nil {
				return err
			}
			if went != 0 {
				joined++
			}
			if _, err := tx.ExecContext(ctx, `UPDATE user SET name = ?, role = CASE WHEN seen_at IS NULL THEN ? ELSE role END
				WHERE id = ?`, listed.Name, listed.Role, id); err != nil {
				return err
			}
		}
		return nil
	})
	return joined, err
}
