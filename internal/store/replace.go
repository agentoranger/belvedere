package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/visit"
)

// A restore replaces the whole database with a file an admin uploaded, and a
// reset replaces it with an empty one. Both are staged while the service
// runs and put in place by ApplyPending at the next start, so that no
// database is ever swapped under running requests.
//
// The files of a replacement, beside the database:
const (
	uploadFile  = "upload.db"    // an upload, while it is checked
	pendingFile = "pending.db"   // the database that takes over at the next start
	pendingNote = "pending.json" // what it is, and who staged it
)

// The safety copies: the database as it was before it was migrated, restored
// over or reset. A newer copy of the same name replaces the older one.
const (
	beforeMigration = "before-migration.db"
	beforeRestore   = "before-restore.db"
	beforeReset     = "before-reset.db"
)

// SafetyCopyLife is how long a safety copy is kept. Until then, a wrong step
// can be undone by someone with a shell on the container.
const SafetyCopyLife = 7 * 24 * time.Hour

// ErrPending is the answer to a restore or a reset while another one waits
// for the restart that applies it.
var ErrPending = errors.New("a restore or a reset is already waiting for the restart")

// Refused is why the store does not do what an Administrator asked of it, in
// words for the page: an uploaded file that is not restored, a tuning that
// is no tuning, a check that found damage.
type Refused string

func (r Refused) Error() string { return string(r) }

// pending is the note beside a staged database.
type pending struct {
	Kind visit.EventType `json:"kind"` // restore or reset
	By   string          `json:"by"`
	At   time.Time       `json:"at"`
}

// sibling is the path of a file beside the database.
func (s *Store) sibling(name string) string {
	return filepath.Join(filepath.Dir(s.path), name)
}

// removeDatabase removes a database file and whatever SQLite keeps beside
// it. A file that is not there is no error.
func removeDatabase(dir *os.Root, name string) error {
	var errs []error
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if err := dir.Remove(name + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// writeFile makes a new file of what a reader holds, and has it on the disk
// before it returns.
func writeFile(dir *os.Root, name string, from io.Reader) error {
	file, err := dir.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err = io.Copy(file, from); err == nil {
		err = file.Sync()
	}
	return errors.Join(err, file.Close())
}

// keep writes a safety copy of the open database under the given name, in
// place of an older copy of that name.
func (s *Store) keep(ctx context.Context, name string) error {
	fresh := name + ".new"
	if err := removeDatabase(s.dir, fresh); err != nil {
		return err
	}
	if err := s.Snapshot(ctx, s.sibling(fresh)); err != nil {
		return err
	}
	return s.dir.Rename(fresh, name)
}

// ExpireSafetyCopies removes each safety copy that is older than
// SafetyCopyLife.
func (s *Store) ExpireSafetyCopies(now time.Time) error {
	var errs []error
	for _, name := range []string{beforeMigration, beforeRestore, beforeReset} {
		info, err := s.dir.Stat(name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			errs = append(errs, err)
		case now.Sub(info.ModTime()) > SafetyCopyLife:
			errs = append(errs, removeDatabase(s.dir, name))
		}
	}
	return errors.Join(errs...)
}

// stage makes the staged database the one that takes over at the next start.
// The note is written last and in one step: a staged file without its note
// was never accepted.
func (s *Store) stage(kind visit.EventType, by string, now time.Time) error {
	body, err := json.Marshal(pending{Kind: kind, By: by, At: now.UTC()})
	if err != nil {
		return err
	}
	fresh := pendingNote + ".new"
	if err := s.dir.WriteFile(fresh, body, 0o600); err != nil {
		return err
	}
	return s.dir.Rename(fresh, pendingNote)
}

func (s *Store) notPending() error {
	if _, err := s.dir.Stat(pendingNote); err == nil {
		return ErrPending
	}
	return nil
}

// StageRestore takes an uploaded database file, checks it, and stages it to
// replace the database at the next start. Nothing changes before every
// check has passed: a file that fails one is deleted, and the error is a
// Refused that says which.
func (s *Store) StageRestore(ctx context.Context, upload io.Reader, by string, now time.Time) error {
	s.staging.Lock()
	defer s.staging.Unlock()
	if err := s.notPending(); err != nil {
		return err
	}
	// Whatever is left of the upload when this returns is not wanted.
	defer removeDatabase(s.dir, uploadFile)

	if err := removeDatabase(s.dir, uploadFile); err != nil {
		return err
	}
	if err := writeFile(s.dir, uploadFile, upload); err != nil {
		return fmt.Errorf("store the upload: %w", err)
	}
	if err := check(ctx, s.sibling(uploadFile)); err != nil {
		return err
	}
	if err := removeDatabase(s.dir, pendingFile); err != nil {
		return err
	}
	if err := s.dir.Rename(uploadFile, pendingFile); err != nil {
		return err
	}
	return s.stage(visit.Restore, by, now)
}

// StageReset stages an empty database to take this one's place at the next
// start: no visits, no NDA text, no kiosks, and no account but the first.
// The sites and the settings, the look among them, are carried over.
func (s *Store) StageReset(ctx context.Context, by string, now time.Time) error {
	s.staging.Lock()
	defer s.staging.Unlock()
	if err := s.notPending(); err != nil {
		return err
	}
	if err := removeDatabase(s.dir, pendingFile); err != nil {
		return err
	}
	empty, err := openFile(ctx, s.sibling(pendingFile), false)
	if err == nil {
		err = errors.Join(s.carrySettings(ctx, empty), empty.Close())
	}
	if err != nil {
		return errors.Join(fmt.Errorf("make the empty database: %w", err), removeDatabase(s.dir, pendingFile))
	}
	return s.stage(visit.Reset, by, now)
}

// check holds an uploaded file to every test a restore asks for. The file is
// opened read-only and as one that nobody else writes, with nothing in its
// schema trusted to run.
func check(ctx context.Context, path string) error {
	q := url.Values{}
	q.Set("mode", "ro")
	q.Set("immutable", "1")
	q.Add("_pragma", "query_only(ON)")
	q.Add("_pragma", "trusted_schema(OFF)")
	q.Add("_pragma", "cell_size_check(ON)")
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	var whole string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check(1)").Scan(&whole); err != nil || whole != "ok" {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return Refused("The file is not an intact SQLite database.")
	}
	var application, version int
	if err := db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application); err != nil {
		return err
	}
	if application != ApplicationID {
		return Refused("The file is not a " + brand.Name + " database.")
	}
	if err := db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	list, err := loadMigrations()
	if err != nil {
		return err
	}
	switch {
	case version < 1:
		return Refused("The file has no " + brand.Name + " schema.")
	case version > len(list):
		return Refused(fmt.Sprintf("The file's schema version %d is newer than the installed version %d. Update %s, then restore.", version, len(list), brand.Name))
	}

	// Tables, indexes and triggers exactly as the migrations make them for
	// that version: a file whose append-only triggers were removed is not a
	// record.
	want, err := madeSchema(ctx, list[:version])
	if err != nil {
		return err
	}
	have, err := readSchema(ctx, db)
	if err != nil {
		return Refused("The file's schema could not be read.")
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		switch text, ok := have[name]; {
		case !ok:
			return Refused("The file's schema does not match: the " + name + " is missing.")
		case text != want[name]:
			return Refused("The file's schema does not match: the " + name + " was changed.")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(have)) {
		if _, ok := want[name]; !ok {
			return Refused("The file's schema does not match: the " + name + " is unexpected.")
		}
	}

	// A record that cannot be read is a problem of the report, with its cause.
	report, _ := verify(ctx, db, nil)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case !report.OK():
		return Refused("The file's visit log failed verification: " + report.Problems[0] + ".")
	}
	return nil
}

// readSchema lists what a database's schema holds: each table, index and
// trigger by its kind and name, with the statement that made it. Only
// SQLite's two statistics tables are left out, by kind and whole name: they
// appear once PRAGMA optimize has analyzed anything, and are no part of the
// record. A name that starts with sqlite_ proves nothing, because whoever
// holds the file can give a trigger or an index such a name.
func readSchema(ctx context.Context, db *sql.DB) (map[string]string, error) {
	rows, err := db.QueryContext(ctx, "SELECT type, name, COALESCE(sql, '') FROM sqlite_schema WHERE NOT (type = 'table' AND name IN ('sqlite_stat1', 'sqlite_stat4'))")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	schema := map[string]string{}
	for rows.Next() {
		var kind, name, text string
		if err := rows.Scan(&kind, &name, &text); err != nil {
			return nil, err
		}
		schema[kind+" "+name] = text
	}
	return schema, rows.Err()
}

// madeSchema is the schema the given migrations make, read from a database
// in memory that they were applied to.
func madeSchema(ctx context.Context, list []migration) (map[string]string, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	// One connection: every other one would be another empty database.
	db.SetMaxOpenConns(1)
	for _, m := range list {
		if err := m.apply(ctx, db); err != nil {
			return nil, err
		}
	}
	return readSchema(ctx, db)
}

// tablet is a kiosk's whole row, as a restore carries it from the database
// it replaces into the one that takes over.
type tablet struct {
	id                                                  int64
	site, label, created                                string
	codeHash, codeExpires, tokenHash, enrolled, revoked sql.NullString
	// key is the browser's public key, or nil where the row holds none: a
	// nil that is written back as NULL, which an empty slice might not be.
	key any
}

func (s *Store) tablets(ctx context.Context) ([]tablet, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, site, label, created_at, code_hash, code_expires_at,
		token_hash, enrolled_at, revoked_at, device_key FROM kiosk ORDER BY id`)
	return collect(rows, err, func(row scanner) (tablet, error) {
		var t tablet
		err := row.Scan(&t.id, &t.site, &t.label, &t.created, &t.codeHash, &t.codeExpires, &t.tokenHash, &t.enrolled, &t.revoked, &t.key)
		return t, err
	})
}

// keepTablets brings the installation's tablets into a restored database:
// nobody enrolls a tablet again because the record was restored, and a
// tablet that was revoked does not come back with an older snapshot. A
// tablet the snapshot knows as well is as it is now. One that was enrolled
// since the snapshot was taken is added under the next free number, since
// the snapshot's events may name its old number for another tablet. A
// tablet only the snapshot knows stays as the snapshot has it, but for the
// key of a browser that is enrolled here: a key is one browser's, and the
// row it has here is the one that browser's cookie names.
func (s *Store) keepTablets(ctx context.Context, list []tablet) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, t := range list {
			if _, err := tx.ExecContext(ctx, `UPDATE kiosk SET device_key = NULL WHERE device_key = ?`, t.key); err != nil {
				return err
			}
			// The same tablet is the same number, site and moment it was made.
			result, err := tx.ExecContext(ctx, `UPDATE OR IGNORE kiosk
				SET label = ?, code_hash = ?, code_expires_at = ?, token_hash = ?, enrolled_at = ?, revoked_at = ?, device_key = ?
				WHERE id = ? AND site = ? AND created_at = ?`,
				t.label, t.codeHash, t.codeExpires, t.tokenHash, t.enrolled, t.revoked, t.key, t.id, t.site, t.created)
			if err != nil {
				return err
			}
			same, err := result.RowsAffected()
			if err != nil {
				return err
			}
			// Of the others, only a tablet in use is worth a row.
			if same == 0 && t.tokenHash.Valid && !t.revoked.Valid {
				if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO kiosk (site, label, token_hash, created_at, enrolled_at, device_key)
					VALUES (?, ?, ?, ?, ?, ?)`, t.site, t.label, t.tokenHash, t.created, t.enrolled, t.key); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// markReplaced writes the first event of a database that takes another
// one's place: a restore or reset event whose replaced head is the last row
// hash of the chain it replaces, so that the chain itself shows that an
// earlier record existed and where it ended. Every admin session the file
// brought with it ends. Called twice for the same replacement, it writes
// once, but over a database that was empty: its head is every empty one's,
// so a snapshot that ends with such an event would otherwise pass for a
// start that was cut short, and its restore would leave no event.
func (s *Store) markReplaced(ctx context.Context, kind visit.EventType, replaced string, now time.Time) (Head, error) {
	var head Head
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var lastKind string
		var lastReplaced sql.NullString
		err := tx.QueryRowContext(ctx, "SELECT type, replaced_head FROM event ORDER BY seq DESC LIMIT 1").Scan(&lastKind, &lastReplaced)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err != nil || lastKind != string(kind) || lastReplaced.String != replaced || replaced == visit.GenesisHash {
			if _, err := appendEvent(ctx, tx, visit.Event{Type: kind, At: now, ReplacedHead: replaced}); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM admin_session"); err != nil {
			return err
		}
		head, err = headIn(ctx, tx)
		return err
	})
	return head, err
}

// Replacement is what ApplyPending did.
type Replacement struct {
	// Kind is visit.Restore or visit.Reset.
	Kind visit.EventType
	// By is the admin who staged it.
	By string
	// Replaced is the head of the database that was replaced, which is kept
	// beside the new one as a safety copy.
	Replaced Head
	// Head is the head of the database that took over: the event that names
	// Replaced.
	Head Head
	// Unread is why the replaced database's head or tablets could not be
	// read, and are missing here; nil for a database that read.
	Unread error
}

// ApplyPending puts a staged restore or reset in place. It runs at startup,
// before the database at path is opened, and returns nil when nothing was
// staged.
//
// The database stays as it is until the last step, which is one rename, so a
// start that is cut short anywhere is finished by the next one. A staged
// database that cannot be applied is discarded with the error, and the
// service goes on with the database it had.
func ApplyPending(ctx context.Context, path string, now time.Time) (*Replacement, error) {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	name := filepath.Base(path)

	// An upload that was being checked when the service stopped.
	if err := removeDatabase(dir, uploadFile); err != nil {
		return nil, err
	}
	body, err := dir.ReadFile(pendingNote)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, removeDatabase(dir, pendingFile)
	}
	if err != nil {
		return nil, err
	}
	if _, err := dir.Stat(pendingFile); errors.Is(err, fs.ErrNotExist) {
		// The swap was made and only the note is left.
		return nil, dir.Remove(pendingNote)
	}

	replacement, err := replace(ctx, dir, path, body, now)
	// A start that was told to stop was cut short, not refused: what is staged
	// stays for the next one.
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	if err != nil {
		return nil, errors.Join(err, dir.Remove(pendingNote), removeDatabase(dir, pendingFile))
	}
	if err := dir.Rename(pendingFile, name); err != nil {
		return nil, errors.Join(err, dir.Remove(pendingNote), removeDatabase(dir, pendingFile))
	}
	return replacement, errors.Join(dir.Remove(pendingNote), removeDatabase(dir, pendingFile))
}

// replace does everything of a replacement but the rename: the safety copy
// of the old database, the tablets a restore keeps, and the first event of
// the new one.
func replace(ctx context.Context, dir *os.Root, path string, note []byte, now time.Time) (*Replacement, error) {
	var staged pending
	if err := json.Unmarshal(note, &staged); err != nil {
		return nil, fmt.Errorf("%s: %w", pendingNote, err)
	}
	copyName := beforeRestore
	switch staged.Kind {
	case visit.Restore:
	case visit.Reset:
		copyName = beforeReset
	default:
		return nil, fmt.Errorf("%s: %q is neither a restore nor a reset", pendingNote, staged.Kind)
	}
	result := &Replacement{Kind: staged.Kind, By: staged.By}

	// A restore changes the record, and not which tablets are enrolled.
	var tablets []tablet
	old, err := openFile(ctx, path, false)
	if err == nil {
		result.Replaced, err = old.Head(ctx)
		if err == nil && staged.Kind == visit.Restore {
			tablets, err = old.tablets(ctx)
		}
		// Closing checkpoints the old database's write-ahead log, which must
		// not outlive the file it belongs to.
		err = errors.Join(err, old.Close())
	}
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	// A database that no longer reads is what a restore is the remedy for. It
	// is replaced all the same: the new record names no head where the old
	// one could not be read, the tablets enroll again where the old ones
	// could not, and the start says so.
	if err != nil {
		result.Unread, tablets = err, nil
	}
	// The closed file is the whole database, and it is kept as it lies. A copy
	// made through SQLite needs every page of it to read.
	aside := copyName + ".new"
	if err := removeDatabase(dir, aside); err != nil {
		return nil, err
	}
	file, err := dir.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	if err := errors.Join(writeFile(dir, aside, file), file.Close()); err != nil {
		// A copy that was cut short holds guests' details under a name that
		// nothing expires.
		return nil, errors.Join(err, removeDatabase(dir, aside))
	}
	if err := dir.Rename(aside, copyName); err != nil {
		return nil, err
	}
	// A database that was closed has no write-ahead log left. One that could
	// not be read may, and what was committed into it is in no other place:
	// it is kept beside the copy, under the name SQLite pairs with it.
	if err := dir.Remove(copyName + "-wal"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	switch log, err := dir.Open(filepath.Base(path) + "-wal"); {
	case err == nil:
		if err := errors.Join(writeFile(dir, copyName+"-wal", log), log.Close()); err != nil {
			return nil, errors.Join(err, dir.Remove(copyName+"-wal"))
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}

	fresh, err := openFile(ctx, filepath.Join(filepath.Dir(path), pendingFile), false)
	if err != nil {
		return nil, err
	}
	if err = fresh.keepTablets(ctx, tablets); err == nil {
		result.Head, err = fresh.markReplaced(ctx, staged.Kind, result.Replaced.Hash, now)
	}
	if err = errors.Join(err, fresh.Close()); err != nil {
		return nil, err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := dir.Remove(filepath.Base(path) + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	return result, nil
}
