package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// The alert follows each measurement: raised below 500 MB, cleared from
// there on. A measurement that failed is an error, and says nothing about
// the disk. Nor does one during an update run, whose builds take much of the
// disk for some minutes, so nothing is measured then.
func TestJobsRaiseTheAlertOfANearlyFullDisk(t *testing.T) {
	t.Parallel()
	s := newScheduled(t)
	const measuring = "check the free disk space"
	const running, ended = "2026-12-25 02:00:01 Building Caddy\n", "2026-12-25 02:05:01 Update completed\n"
	unmeasured := errors.New("the disk does not answer")
	for _, test := range []struct {
		output string
		free   uint64
		failed error
		raised bool
	}{
		{ended, 500 << 20, nil, false},
		{ended, 0, unmeasured, false},
		{running, 0, nil, false},
		{ended, 500<<20 - 1, nil, true},
		{ended, 1 << 40, unmeasured, true},
		{running, 1 << 40, nil, true},
		{ended, 500 << 20, nil, false},
	} {
		s.free, s.unmeasured = test.free, test.failed
		if err := os.WriteFile(filepath.Join(s.answers, system.OutputFile), []byte(test.output), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := s.run(measuring, time.Now()); !errors.Is(err, test.failed) || s.raised(web.DiskLow) != test.raised {
			t.Errorf("the job %q with %d bytes free, the fault %v and the update output %q: error %v, the alerts %v; want that fault, and %s raised: %v",
				measuring, test.free, test.failed, test.output, err, s.alerts.List(), web.DiskLow, test.raised)
		}
	}
	// A run that was requested may never begin: on a full disk, the root job
	// cannot record that it starts one.
	s.free = 0
	if err := errors.Join(s.desk.UpdateNow(), s.run(measuring, time.Now())); err != nil || !s.raised(web.DiskLow) {
		t.Errorf("the job %q on a full disk while an update run is requested: error %v, the alerts %v; want %s", measuring, err, s.alerts.List(), web.DiskLow)
	}
}

// What the service measures is what df calls available, without the space
// that only root may use. Other tests write to the disk between the two
// measurements, so both are repeated until they agree to the megabyte.
func TestFreeSpaceIsWhatIsAvailable(t *testing.T) {
	t.Parallel()
	var free, available uint64
	for range 100 {
		out, err := exec.CommandContext(t.Context(), "df", "--output=avail", "-B1", ".").Output()
		if err != nil {
			t.Fatal(err)
		}
		// The number is under the column's heading.
		words := strings.Fields(string(out))
		if available, err = strconv.ParseUint(words[len(words)-1], 10, 64); err != nil {
			t.Fatal(err)
		}
		if free, err = freeSpace("."); err != nil {
			t.Fatal(err)
		}
		if free>>20 == available>>20 {
			break
		}
	}
	if free>>20 != available>>20 {
		t.Errorf("freeSpace returned %d bytes, and df names %d as available", free, available)
	}
	if free, err := freeSpace(filepath.Join(t.TempDir(), "gone")); err == nil {
		t.Errorf("freeSpace of a folder that does not exist returned %d bytes and no error", free)
	}
}
