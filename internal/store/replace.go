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

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/visit"
)

// A restore replaces the whole database with a file an admin uploaded, and a
// reset replaces it with an empty one. Both are staged while the service
// runs and moved into place by ApplyPending at the next start, so that a
// database is never swapped out under running requests.
//
// The files of a replacement, stored beside the database:
const (
	uploadFile  = "upload.db"    // an upload, while it is being checked
	pendingFile = "pending.db"   // the database that takes over at the next start
	pendingNote = "pending.json" // the kind of replacement, and who staged it
)

// The safety copies: the database as it was before a migration, a restore or
// a reset. A newer copy with the same name replaces the older one.
const (
	beforeMigration = "before-migration.db"
	beforeRestore   = "before-restore.db"
	beforeReset     = "before-reset.db"
)

// SafetyCopyLife is how long a safety copy is kept. Until it expires,
// someone with a shell on the container can undo a mistaken step.
const SafetyCopyLife = 7 * 24 * time.Hour

// ErrPending is returned for a restore or a reset while another one is
// waiting for the restart that applies it.
var ErrPending = errors.New("a restore or a reset is already waiting for the restart")

// Refused is the reason the store rejected an Administrator's request,
// written as text for the page: an uploaded file that cannot be restored,
// an invalid tuning, an integrity check that found corruption.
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

// removeDatabase deletes a database file and the files SQLite keeps beside
// it. A missing file is not an error.
func removeDatabase(dir *os.Root, name string) error {
	var errs []error
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if err := dir.Remove(name + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// writeFile creates a new file with the contents of a reader, and syncs it
// to disk before it returns.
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

// unfinished is the name a safety copy has while it is written. A file of
// that name is never a usable copy, and it holds guests' details: whatever
// fails to finish a copy removes the file, and ExpireSafetyCopies removes one
// that a stopped process left.
func unfinished(name string) string {
	return name + ".new"
}

// keep writes a safety copy of the open database under the given name, in
// place of an older copy of that name.
func (s *Store) keep(ctx context.Context, name string) error {
	fresh := unfinished(name)
	if err := removeDatabase(s.dir, fresh); err != nil {
		return err
	}
	err := s.Snapshot(ctx, s.sibling(fresh))
	if err == nil {
		err = s.dir.Rename(fresh, name)
	}
	if err != nil {
		// SQLite leaves the file of a snapshot that failed. keep runs only
		// when there is something to migrate, so no later start would
		// remove it.
		return errors.Join(err, removeDatabase(s.dir, fresh))
	}
	return nil
}

// ExpireSafetyCopies removes each safety copy that is older than
// SafetyCopyLife, and at once a copy that was never finished: copies are
// made only while the service starts.
func (s *Store) ExpireSafetyCopies(now time.Time) error {
	var errs []error
	for _, name := range []string{beforeMigration, beforeRestore, beforeReset} {
		errs = append(errs, removeDatabase(s.dir, unfinished(name)))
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
// The note is written last and atomically: a staged file without its note
// was never accepted.
func (s *Store) stage(kind visit.EventType, by string, now time.Time) error {
	body, err := json.Marshal(pending{Kind: kind, By: by, At: now.UTC()})
	if err != nil {
		return err
	}
	return atomicfile.Write(s.dir, pendingNote, body)
}

func (s *Store) notPending() error {
	if _, err := s.dir.Stat(pendingNote); err == nil {
		return ErrPending
	}
	return nil
}

// StageRestore takes an uploaded database file, checks it, and stages it to
// replace the database at the next start. Nothing changes until every check
// has passed: a file that fails a check is deleted, and the error is a
// Refused that describes the failure.
func (s *Store) StageRestore(ctx context.Context, upload io.Reader, by string, now time.Time) error {
	s.staging.Lock()
	defer s.staging.Unlock()
	if err := s.notPending(); err != nil {
		return err
	}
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

// StageReset stages an empty database to replace this one at the next
// start: no visits, no NDA text, no kiosks, and no account except the
// first. The sites and the settings, including the appearance settings, are
// carried over.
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

// check runs every test that a restore requires on an uploaded file. The
// file is opened read-only and as immutable (no other process writes it),
// and nothing in its schema is trusted to run.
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
		return Refused("the file is not an intact SQLite database.")
	}
	var application, version int
	if err := db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application); err != nil {
		return err
	}
	if application != ApplicationID {
		return Refused("the file is not a " + brand.Name + " database.")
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
		return Refused("the file has no " + brand.Name + " schema.")
	case version > len(list):
		return Refused(fmt.Sprintf("the schema version %d of the file is newer than the installed version %d. Update %s, then restore.", version, len(list), brand.Name))
	}

	// The tables, indexes and triggers must be exactly those the migrations
	// create for that version: a file whose append-only triggers were
	// removed is not a valid record.
	want, err := madeSchema(ctx, list[:version])
	if err != nil {
		return err
	}
	have, err := readSchema(ctx, db)
	if err != nil {
		return Refused("the schema of the file could not be read.")
	}
	for _, name := range slices.Sorted(maps.Keys(want)) {
		switch text, ok := have[name]; {
		case !ok:
			return Refused("the schema of the file does not match (the " + name + " is missing).")
		case text != want[name]:
			return Refused("the schema of the file does not match (the " + name + " was changed).")
		}
	}
	for _, name := range slices.Sorted(maps.Keys(have)) {
		if _, ok := want[name]; !ok {
			return Refused("the schema of the file does not match (the " + name + " is unexpected).")
		}
	}

	// verify reports an unreadable record as a problem, with its cause.
	report, _ := verify(ctx, db, nil)
	switch {
	case ctx.Err() != nil:
		return ctx.Err()
	case !report.OK():
		return Refused("the visit log in the file failed verification (" + report.Problems[0] + ").")
	}
	return nil
}

// readSchema lists the contents of a database's schema: each table, index
// and trigger, keyed by its type and name, with the statement that created
// it. Only SQLite's two statistics tables are excluded, matched by type and
// full name: they appear once PRAGMA optimize has analyzed anything, and
// are not part of the record. A name that starts with sqlite_ proves
// nothing, because anyone who has the file can give a trigger or an index
// such a name.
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

// madeSchema returns the schema the given migrations create, read from an
// in-memory database that they were applied to.
func madeSchema(ctx context.Context, list []migration) (map[string]string, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	// Use one connection: each additional connection would open a separate
	// empty database.
	db.SetMaxOpenConns(1)
	for _, m := range list {
		if err := m.apply(ctx, db); err != nil {
			return nil, err
		}
	}
	return readSchema(ctx, db)
}

// tablet is a kiosk's full row, which a restore carries from the database
// it replaces into the new one.
type tablet struct {
	id                                                  int64
	site, label, created                                string
	codeHash, codeExpires, tokenHash, enrolled, revoked sql.NullString
	// key is the browser's public key, or nil if the row holds none. A nil
	// value is written back as NULL, which an empty slice might not be.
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

// keepTablets copies the installation's tablets into a restored database:
// a restore of the record does not force anyone to enroll a tablet again,
// and a tablet that was revoked does not come back with an older snapshot.
// A tablet that the snapshot also has is set to its current state. A tablet
// enrolled since the snapshot was taken is added under the next free id,
// because the snapshot's events may use its old id for a different tablet.
// A tablet that only the snapshot has stays as the snapshot has it, except
// for the key of a browser enrolled here: a key belongs to one browser, and
// its row here is the one that browser's cookie refers to.
func (s *Store) keepTablets(ctx context.Context, list []tablet) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, t := range list {
			// Every other row loses the key. The row that holds this tablet's
			// token is the tablet itself, and keeps it: an interrupted start
			// that got past this function added that row under an id of its
			// own.
			if _, err := tx.ExecContext(ctx, `UPDATE kiosk SET device_key = NULL WHERE device_key = ? AND token_hash IS NOT ?`, t.key, t.tokenHash); err != nil {
				return err
			}
			// A row is the same tablet if its id, site and creation time
			// match.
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
			// Of the other tablets, only one in use gets a row.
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

// markReplaced writes the first event of a database that replaces another:
// a restore or reset event whose replaced head is the last row hash of the
// chain it replaces. The chain itself then shows that an earlier record
// existed and where it ended. Every admin session that came with the file
// is ended.
//
// Called twice for the same replacement, it writes the event only once,
// except over a database that was empty. Every empty database has the same
// head, so a snapshot that ends with such an event would otherwise be taken
// for an interrupted start, and its restore would leave no event.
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

// Replacement describes what ApplyPending did.
type Replacement struct {
	// Kind is visit.Restore or visit.Reset.
	Kind visit.EventType
	// By is the admin who staged it.
	By string
	// Replaced is the head of the database that was replaced, which is kept
	// beside the new one as a safety copy. Its sequence number is zero when
	// an earlier start did the replacement: the new record holds only the
	// hash.
	Replaced Head
	// Head is the head of the database that took over: the event that names
	// Replaced.
	Head Head
	// Unread is the error that prevented reading the replaced database's
	// head or tablets, which are then missing here; nil if the database
	// could be read.
	Unread error
}

// ApplyPending moves a staged restore or reset into place. It runs at
// startup, before the database at path is opened, and returns nil if
// nothing was staged.
//
// The database is unchanged until the last step, which is a single rename,
// so a start that is interrupted at any point is completed by the next one.
// A staged database that cannot be applied is discarded and the error is
// returned, and the service continues with the database it had. An error
// that comes with a replacement means that the database was replaced and
// that the staged files could not all be removed afterwards.
func ApplyPending(ctx context.Context, path string, now time.Time) (*Replacement, error) {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	name := filepath.Base(path)

	// Delete an upload that was being checked when the service stopped.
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
		// The rename was done and only the note is left: the start that did
		// it stopped before it removed the note, so it returned nothing. The
		// note stays until this start has read what that one did.
		replacement, err := unreported(ctx, path, body)
		if err != nil {
			return nil, fmt.Errorf("a replacement that an earlier start completed: %w", err)
		}
		return replacement, dir.Remove(pendingNote)
	}

	replacement, err := replace(ctx, dir, path, body, now)
	// A canceled start was interrupted, not rejected: the staged files are
	// kept for the next start.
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

// unreported returns the replacement that an earlier start put in place
// without returning it, so that every replacement is reported by a start.
// That start stopped between the rename and the removal of the note, and
// wrote nothing to the new record after its first event. Once the record's
// newest event is another one, a start has returned the replacement, and
// unreported returns nil. Of the replaced database's head only the hash is
// left, in the event that names it.
func unreported(ctx context.Context, path string, note []byte) (*Replacement, error) {
	var staged pending
	if json.Unmarshal(note, &staged) != nil {
		// No replacement is made with a note that cannot be read.
		return nil, nil
	}
	db, err := openFile(ctx, path, true)
	if err != nil {
		return nil, err
	}
	var found *Replacement
	var kind string
	var replaced sql.NullString
	err = db.read.QueryRowContext(ctx, "SELECT type, replaced_head FROM event ORDER BY seq DESC LIMIT 1").Scan(&kind, &replaced)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		err = nil
	case err == nil && kind == string(staged.Kind):
		found = &Replacement{Kind: staged.Kind, By: staged.By, Replaced: Head{Hash: replaced.String}}
		found.Head, err = db.Head(ctx)
	}
	if err = errors.Join(err, db.Close()); err != nil {
		return nil, err
	}
	return found, nil
}

// replace does every step of a replacement except the rename: the safety
// copy of the old database, the tablets a restore keeps, and the first
// event of the new database.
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

	// A restore changes the record, not which tablets are enrolled.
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
	// A restore is the remedy for a database that can no longer be read, so
	// such a database is replaced anyway. If its head could not be read, the
	// new record names no head; if its tablets could not be read, the
	// tablets must enroll again; and the start reports this.
	if err != nil {
		result.Unread, tablets = err, nil
	}
	// The closed file is the whole database, and it is copied byte for byte.
	// A copy made through SQLite would need every page to be readable.
	aside := unfinished(copyName)
	if err := removeDatabase(dir, aside); err != nil {
		return nil, err
	}
	file, err := dir.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	if err := errors.Join(writeFile(dir, aside, file), file.Close()); err != nil {
		return nil, errors.Join(err, removeDatabase(dir, aside))
	}
	if err := dir.Rename(aside, copyName); err != nil {
		return nil, errors.Join(err, removeDatabase(dir, aside))
	}
	// A database that was closed has no write-ahead log left. One that could
	// not be read may still have one, and the transactions committed to it
	// exist nowhere else: the log is kept beside the copy, under the name
	// SQLite pairs with the copy.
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
