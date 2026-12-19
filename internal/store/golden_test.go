package store

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
)

// goldenRecord is the SHA-256 of every column of every event that the
// workload of TestRecordOfAFixedWorkloadIsUnchanged writes, in record order.
// It was taken from the code before a change to how events are appended,
// so that the test shows the change writes the same record byte for byte:
// the same sequence numbers, the same links and the same hashes.
const goldenRecord = "3de34af60973ae98e7375842674986dbe03487817ad793d1925232d561bd28f4"

// recordDigest hashes every column of every event, in record order.
func recordDigest(t *testing.T, s *Store) (string, int) {
	t.Helper()
	rows, err := s.read.Query(`SELECT seq, quote(visit_id), type, quote(site), quote(kiosk_id), at,
		quote(nda_version_id), quote(detail_digest), quote(replaced_head), prev_hash, row_hash FROM event ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	h := sha256.New()
	n := 0
	for rows.Next() {
		var seq int64
		var visitID, kind, site, kiosk, at, nda, digest, replaced, prev, row string
		if err := rows.Scan(&seq, &visitID, &kind, &site, &kiosk, &at, &nda, &digest, &replaced, &prev, &row); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(h, "%d|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s\n", seq, visitID, kind, site, kiosk, at, nda, digest, replaced, prev, row)
		n++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil)), n
}

// A fixed workload, with a fixed clock, fixed visit ids and a fixed source of
// randomness for the salts, writes the same record that it wrote before: the
// check-ins and check-outs, a midnight close of several visits, a purge of
// several in one run, and the removal of a site that closes its open visits.
//
// Not parallel: cryptotest.SetGlobalRandom makes every source of randomness
// in the process deterministic, which a test that runs beside others may not
// do.
func TestRecordOfAFixedWorkloadIsUnchanged(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	f := setup(t)
	ctx := t.Context()
	const day = 24 * time.Hour
	if err := f.PutSite(ctx, Site{Code: "STL", Name: "St. Louis", Zone: "America/Chicago"}); err != nil {
		t.Fatal(err)
	}
	other, code, err := f.CreateKiosk(ctx, "STL", "Lobby", t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Enroll(ctx, code, nil, t0); err != nil {
		t.Fatal(err)
	}
	other.Site = "STL"
	// Twelve visits at NYC over three days before today, and four at STL.
	for n := range 12 {
		f.checkIn(t, n+1, fmt.Sprintf("Guest %d", n), midnight.Add(-time.Duration(3-n/4)*day+time.Duration(n)*time.Hour))
	}
	for n := range 4 {
		if _, err := f.CheckIn(ctx, other, detail(100+n, fmt.Sprintf("Visitor %d", n)), f.nda.ID, "", true, midnight.Add(time.Duration(n)*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	// Some leave, one undoes the check-out, staff closes one.
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(10), midnight.Add(-day), midnight.Add(-day+11*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.CheckOut(ctx, f.kiosk, storetest.VisitID(11), midnight.Add(-day), midnight.Add(-day+12*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.UndoCheckOut(ctx, f.kiosk, storetest.VisitID(11), midnight.Add(-day+12*time.Hour+5*time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := f.StaffCheckOut(ctx, storetest.VisitID(12), User{Role: RoleAdministrator}, midnight.Add(-day+13*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// The midnight close takes every open visit at NYC, and a purge the
	// visits of the first two days.
	if closed, err := f.AutoClose(ctx, "NYC", midnight, midnight); err != nil || closed != 10 {
		t.Fatalf("AutoClose: closed %d, error %v, want 10 and no error", closed, err)
	}
	if purged, err := f.Purge(ctx, midnight.Add(-day), t0); err != nil || purged != 8 {
		t.Fatalf("Purge: purged %d, error %v, want 8 and no error", purged, err)
	}
	// STL is removed once its tablet is revoked, which closes its visits.
	if err := f.RevokeKiosk(ctx, other.ID, t0); err != nil {
		t.Fatal(err)
	}
	if err := f.RemoveSite(ctx, "STL", t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, events := recordDigest(t, f.Store)
	if report := f.verify(t, nil); !report.OK() || report.Events != int64(events) {
		t.Errorf("Verify of the record: %+v, want no problems and %d events", report, events)
	}
	if got != goldenRecord {
		t.Errorf("the record of the fixed workload (%d events) has the digest %s, want %s", events, got, goldenRecord)
	}
}
