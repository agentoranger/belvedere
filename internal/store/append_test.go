package store

import (
	"database/sql"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/visit"
)

// A run that appends many events reads the chain's head once, inside its
// transaction: a purge of five visits, a midnight close of nine (the five
// purged visits were still open) and the removal of a site with three open
// visits each read it once.
func TestRunsReadTheHeadOncePerTransaction(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	f := fit(t, s)
	ctx := t.Context()
	const day = 24 * time.Hour
	for n := range 5 {
		f.checkIn(t, n+1, "Old Guest", t0.Add(-3*day))
	}
	for n := range 4 {
		f.checkIn(t, n+10, "Stayed", midnight.Add(-time.Hour))
	}
	heads := faults.Count("SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1")
	if purged, err := f.Purge(ctx, t0.Add(-2*day), t0); err != nil || purged != 5 || heads() != 1 {
		t.Errorf("Purge: purged %d, error %v, read the head %d times, want 5, no error and once", purged, err, heads())
	}
	heads = faults.Count("SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1")
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight); err != nil || closed != 9 || heads() != 1 {
		t.Errorf("AutoClose: closed %d, error %v, read the head %d times, want 9, no error and once", closed, err, heads())
	}
	other, code, err := f.CreateKiosk(ctx, "STL", "Lobby", t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Enroll(ctx, code, nil, t0); err != nil {
		t.Fatal(err)
	}
	if err := f.PutSite(ctx, Site{Code: "STL", Name: "St. Louis", Zone: "America/Chicago"}); err != nil {
		t.Fatal(err)
	}
	other.Site = "STL"
	for n := range 3 {
		if _, err := f.CheckIn(ctx, other, detail(n+20, "Visitor"), f.nda.ID, "", true, t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.RevokeKiosk(ctx, other.ID, t0); err != nil {
		t.Fatal(err)
	}
	heads = faults.Count("SELECT seq, row_hash FROM event ORDER BY seq DESC LIMIT 1")
	if err := f.RemoveSite(ctx, "STL", t0); err != nil || heads() != 1 {
		t.Errorf("RemoveSite: error %v, read the head %d times, want no error and once", err, heads())
	}
	if report := f.verify(t, nil); !report.OK() {
		t.Errorf("Verify after the runs reported problems: %+v", report.Problems)
	}
}

// An event appended in the same transaction around the carried head, which
// no code does, makes the next append fail on its sequence number: the
// chain cannot fork, and nothing of the transaction is kept.
func TestACarriedHeadThatIsStaleFailsTheTransaction(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	before := headOf(t, f.Store)
	err := f.tx(ctx, func(tx *sql.Tx) error {
		end := chainEnd{tx: tx}
		if _, err := end.append(ctx, visit.Event{Type: visit.Publish, At: t0, NDAVersion: f.nda.ID, DetailDigest: f.nda.SHA256}); err != nil {
			return err
		}
		if _, err := appendEvent(ctx, tx, visit.Event{Type: visit.Publish, At: t0, NDAVersion: f.nda.ID, DetailDigest: f.nda.SHA256}); err != nil {
			return err
		}
		_, err := end.append(ctx, visit.Event{Type: visit.Publish, At: t0, NDAVersion: f.nda.ID, DetailDigest: f.nda.SHA256})
		return err
	})
	if err == nil || headOf(t, f.Store) != before {
		t.Errorf("a transaction that appends around its carried head: error %v, head %+v, want an error and the head %+v", err, headOf(t, f.Store), before)
	}
}
