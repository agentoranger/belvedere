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

// A restore replaces the database with an uploaded file, a reset with an
// empty one. Both are staged and moved into place by ApplyPending at the
// next start, never under running requests. Their files, beside the
// database:
const (
	uploadFile  = "upload.db"    // an upload, while it is being checked
	pendingFile = "pending.db"   // the database that takes over at the next start
	pendingNote = "pending.json" // the kind of replacement, and who staged it
)

// The safety copies before a migration, a restore or a reset; a newer copy
// replaces an older one.
const (
	beforeMigration = "before-migration.db"
	beforeRestore   = "before-restore.db"
	beforeReset     = "before-reset.db"
)

// safetyCopyLife is how long a safety copy is kept, so someone with a shell
// on the container can undo a mistaken step.
const safetyCopyLife = 7 * 24 * time.Hour

// ErrPending refuses a restore or reset while another awaits the restart.
var ErrPending = errors.New("a restore or a reset is already waiting for the restart")

// Refused is why the store rejected an Administrator's request, as text for
// the page.
type Refused string

func (r Refused) Error() string { return string(r) }

type pending struct {
	Kind visit.EventType `json:"kind"` // restore or reset
	By   string          `json:"by"`
}

func (s *Store) sibling(name string) string {
	return filepath.Join(filepath.Dir(s.path), name)
}

// removeDatabase deletes a database file and SQLite's files beside it; a
// missing file is not an error.
func removeDatabase(dir *os.Root, name string) error {
	var errs []error
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		if err := dir.Remove(name + suffix); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// writeFile creates a new file from a reader and syncs it.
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

// unfinished names a safety copy being written. Such a file is never usable
// and holds guests' details, so a failed copy removes it and
// ExpireSafetyCopies removes one a stopped process left.
func unfinished(name string) string {
	return name + ".new"
}

// safetyCopy writes a safety copy of the open database under name.
func (s *Store) safetyCopy(ctx context.Context, name string) error {
	fresh := unfinished(name)
	if err := removeDatabase(s.dir, fresh); err != nil {
		return err
	}
	err := s.Snapshot(ctx, s.sibling(fresh))
	if err == nil {
		err = s.dir.Rename(fresh, name)
	}
	if err != nil {
		// SQLite leaves a failed snapshot's file, and a later start with
		// nothing to migrate would not make this copy again to replace it.
		return errors.Join(err, removeDatabase(s.dir, fresh))
	}
	return nil
}

// ExpireSafetyCopies removes safety copies older than safetyCopyLife, and
// any unfinished one at once: copies are made only during a start.
func (s *Store) ExpireSafetyCopies(now time.Time) error {
	var errs []error
	for _, name := range []string{beforeMigration, beforeRestore, beforeReset} {
		errs = append(errs, removeDatabase(s.dir, unfinished(name)))
		info, err := s.dir.Stat(name)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			errs = append(errs, err)
		case now.Sub(info.ModTime()) > safetyCopyLife:
			errs = append(errs, removeDatabase(s.dir, name))
		}
	}
	return errors.Join(errs...)
}

// stage writes the note, last and atomically: a staged file without its
// note was never accepted. The acting session is asked for here, so that no
// recovery comes between the two.
func (s *Store) stage(ctx context.Context, kind visit.EventType, by, session string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		if err := acting(ctx, tx, session); err != nil {
			return err
		}
		return atomicfile.WriteJSON(s.dir, pendingNote, pending{Kind: kind, By: by})
	})
}

func (s *Store) notPending() error {
	if _, err := s.dir.Stat(pendingNote); err == nil {
		return ErrPending
	}
	return nil
}

// StageRestore checks an uploaded database and stages it for the next
// start, in the name and the session of an Administrator. A file that fails
// a check is deleted and the error is a Refused.
func (s *Store) StageRestore(ctx context.Context, upload io.Reader, by, session string) error {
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
	return s.stage(ctx, visit.Restore, by, session)
}

// StageReset stages an empty database for the next start: no visits, NDA
// texts or kiosks, and no account but the first, with the password given
// here. Sites and settings carry over.
func (s *Store) StageReset(ctx context.Context, subject, password, by, session string, now time.Time) error {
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
		err = errors.Join(s.carrySettings(ctx, empty), empty.tx(ctx, func(tx *sql.Tx) error {
			return putFirstUser(ctx, tx, subject, password, now)
		}), empty.Close())
	}
	if err != nil {
		return errors.Join(fmt.Errorf("make the empty database: %w", err), removeDatabase(s.dir, pendingFile))
	}
	return s.stage(ctx, visit.Reset, by, session)
}

// check runs every test a restore requires on an uploaded file, opened
// read-only and immutable, with nothing in its schema trusted to run.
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
	if application != applicationID {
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

	// The schema must be exactly what the migrations create for that
	// version: a file without its append-only triggers is no valid record.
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

// readSchema maps each schema object's type and name to its statement. Only
// the two statistics tables, which PRAGMA optimize creates, are excluded,
// by type and full name: anyone with the file can give a trigger an sqlite_
// name.
func readSchema(ctx context.Context, db *sql.DB) (map[string]string, error) {
	return pairs[string](db.QueryContext(ctx, "SELECT type || ' ' || name, COALESCE(sql, '') FROM sqlite_schema WHERE NOT (type = 'table' AND name IN ('sqlite_stat1', 'sqlite_stat4'))"))
}

// madeSchema returns the schema the migrations create in memory.
func madeSchema(ctx context.Context, list []migration) (map[string]string, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	// Each further connection would open another empty database.
	db.SetMaxOpenConns(1)
	for _, m := range list {
		if err := m.apply(ctx, db); err != nil {
			return nil, err
		}
	}
	return readSchema(ctx, db)
}

// tablet is a kiosk's full row, which a restore carries over.
type tablet struct {
	id                                                  int64
	site, label, created                                string
	codeHash, codeExpires, tokenHash, enrolled, revoked sql.NullString
	// key is nil for none, written back as NULL, which an empty slice might
	// not be.
	key any
}

// tablets lists every tablet, the highest number first, so that one which
// gets a new number in keepTablets takes none that a later one still has.
func (s *Store) tablets(ctx context.Context) ([]tablet, error) {
	rows, err := s.read.QueryContext(ctx, `SELECT id, site, label, created_at, code_hash, code_expires_at,
		token_hash, enrolled_at, revoked_at, device_key FROM kiosk ORDER BY id DESC`)
	return collect(rows, err, func(row scanner) (tablet, error) {
		var t tablet
		err := row.Scan(&t.id, &t.site, &t.label, &t.created, &t.codeHash, &t.codeExpires, &t.tokenHash, &t.enrolled, &t.revoked, &t.key)
		return t, err
	})
}

// keepTablets copies the current tablets into a restored database, so a
// restore forces no re-enrollment and revives no revoked tablet. A tablet
// the snapshot also has takes its current state. One it does not have is
// added if it was ever enrolled, also a revoked one, which a later restore
// could revive otherwise; it keeps its number unless the snapshot has
// another tablet under it, which its events may name. One only the snapshot
// has stays, minus any key a browser here holds: a key belongs to the row
// that browser's cookie names.
func (s *Store) keepTablets(ctx context.Context, list []tablet) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		for _, t := range list {
			// Every other row loses the key, except the row holding this
			// tablet's token, which an interrupted start already added.
			if _, err := tx.ExecContext(ctx, `UPDATE kiosk SET device_key = NULL WHERE device_key = ? AND token_hash IS NOT ?`, t.key, t.tokenHash); err != nil {
				return err
			}
			// Same tablet: same site and creation time, and the same number
			// or, where an earlier restore changed that, the same time of
			// enrollment.
			same, err := changed(tx.ExecContext(ctx, `UPDATE OR IGNORE kiosk
				SET label = ?, code_hash = ?, code_expires_at = ?, token_hash = ?, enrolled_at = ?, revoked_at = ?, device_key = ?
				WHERE site = ? AND created_at = ? AND (id = ? OR enrolled_at = ?)`,
				t.label, t.codeHash, t.codeExpires, t.tokenHash, t.enrolled, t.revoked, t.key, t.site, t.created, t.id, t.enrolled))
			if err != nil {
				return err
			}
			if same == 0 && t.enrolled.Valid {
				if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO kiosk
					(id, site, label, created_at, code_hash, code_expires_at, token_hash, enrolled_at, revoked_at, device_key)
					VALUES ((SELECT ?1 WHERE NOT EXISTS (SELECT 1 FROM kiosk WHERE id = ?1)), ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
					t.id, t.site, t.label, t.created, t.codeHash, t.codeExpires, t.tokenHash, t.enrolled, t.revoked, t.key); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// revokeTablets ends every enrollment in a restored snapshot. The database
// it replaces could not be read, so nothing says which of them this
// installation has revoked since the snapshot was taken.
func (s *Store) revokeTablets(ctx context.Context, now time.Time) error {
	_, err := s.write.ExecContext(ctx, `UPDATE kiosk SET revoked_at = COALESCE(revoked_at, ?),
		token_hash = NULL, code_hash = NULL, code_expires_at = NULL, device_key = NULL`, formatTime(now))
	return err
}

// markReplaced writes a replacing database's first event, a restore or
// reset naming the replaced chain's head, so the chain shows where the
// earlier record ended; it ends every admin session the file brought.
//
// A repeat writes the event once, except over an empty database or one that
// could not be read: each names the same head every time, so a snapshot
// ending in such an event would look like an interrupted start and its
// restore would leave no event.
func (s *Store) markReplaced(ctx context.Context, kind visit.EventType, replaced string, now time.Time) (Head, error) {
	var head Head
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var lastKind string
		var lastReplaced sql.NullString
		err := tx.QueryRowContext(ctx, "SELECT type, replaced_head FROM event ORDER BY seq DESC LIMIT 1").Scan(&lastKind, &lastReplaced)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err != nil || lastKind != string(kind) || lastReplaced.String != replaced || replaced == visit.GenesisHash || replaced == "" {
			if err := appendEvent(ctx, tx, visit.Event{Type: kind, At: now, ReplacedHead: replaced}); err != nil {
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
	// Replaced is the replaced database's head (kept as a safety copy). Its
	// sequence number is zero when an earlier start replaced it, as the
	// new record holds only the hash.
	Replaced Head
	// Head is the new database's head: the event that names Replaced.
	Head Head
	// Unread is why the replaced database's head or tablets could not be
	// read, or nil.
	Unread error
}

// ApplyPending moves a staged restore or reset into place at startup,
// before path is opened; nil if nothing was staged. The database changes
// only at the final rename, so the next start completes an interrupted one.
// A staged database that cannot be applied is discarded with the error and
// the old one kept. An error with a replacement means staged files remain.
func ApplyPending(ctx context.Context, path string, now time.Time) (*Replacement, error) {
	dir, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	name := filepath.Base(path)

	// An upload being checked when the service stopped.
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
		// The rename was done but the start stopped before removing the
		// note, so it reported nothing. The note stays until this start has
		// read what that one did.
		replacement, err := unreported(ctx, path, body)
		if err != nil {
			return nil, fmt.Errorf("a replacement that an earlier start completed: %w", err)
		}
		return replacement, dir.Remove(pendingNote)
	}

	replacement, err := replace(ctx, dir, path, body, now)
	// A canceled start keeps the staged files for the next.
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

// unreported returns the replacement an earlier start made but did not
// report, so every one is reported once. It is nil once the newest event is
// no longer the replacement's. Only the replaced head's hash survives.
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

// replace does every step but the rename: the safety copy, the tablets a
// restore keeps, and the new database's first event.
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

	// A restore changes the record, not which tablets are enrolled. Neither
	// kind forgets that a setup code was used, even one used after a reset
	// had copied the settings.
	var tablets []tablet
	var used string
	old, err := openFile(ctx, path, false)
	if err == nil {
		if result.Replaced, err = old.Head(ctx); err == nil {
			used, err = old.Kept(ctx, setupUsed)
		}
		if err == nil && staged.Kind == visit.Restore {
			tablets, err = old.tablets(ctx)
		}
		// Closing checkpoints the WAL, which must not outlive its file.
		err = errors.Join(err, old.Close())
	}
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	// A restore is the remedy for an unreadable database, so it proceeds:
	// the new record names no head, the tablets must enroll again, and the
	// start reports it.
	if err != nil {
		result.Unread, tablets = err, nil
	}
	// Copied byte for byte: a copy through SQLite needs every page readable.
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
	// An unreadable database may keep a WAL whose commits exist nowhere
	// else; it is kept under the name SQLite pairs with the copy.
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
	if result.Unread != nil && staged.Kind == visit.Restore {
		err = fresh.revokeTablets(ctx, now)
	} else {
		err = fresh.keepTablets(ctx, tablets)
	}
	if err == nil && used != "" {
		err = fresh.Keep(ctx, setupUsed, used)
	}
	if err == nil {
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
