package audit

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// The list follows the record visit by visit. A visit that cannot be read
// from the database is not skipped: the run ends with the error, the
// position stays before that visit, and the next run writes it. The
// failure is the database's, so it raises no alert about SharePoint.
func TestFollowStopsAtAVisitThatCannotBeRead(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	f := listedOn(t, true, db)
	f.on()
	f.checkIn(1, "Grace Hopper")
	f.checkIn(2, "Ada Lovelace")
	broken := errors.New("disk I/O error")
	faults.Fail("WHERE c.type = 'check_in' AND c.visit_id = ?", 0, broken)
	f.now = f.now.Add(time.Minute)
	if err := f.audit.Follow(ctx, f.now); !errors.Is(err, broken) {
		t.Errorf("Follow while the first visit cannot be read: error %v, want the error of the failed read", err)
	}
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 0 || f.failing {
		t.Errorf("after the failed run: items %+v, alert %v; want no item, because no visit is written ahead of one that was not, and no alert", items, f.failing)
	}
	// The next run reads the visit and writes both, in the record's order.
	f.follow()
	items := f.provider.Items(f.site, "Visitor Log")
	if len(items) != 2 || items[0]["VisitorName"] != "Grace Hopper" || items[1]["VisitorName"] != "Ada Lovelace" {
		t.Errorf("items in the list after the next run: %+v, want Grace Hopper, then Ada Lovelace", items)
	}
}
