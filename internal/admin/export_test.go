package admin

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// withVisits returns an installation with the given tuning and n visits,
// three minutes apart up to start: most at NYC, one in five at STL, one in
// fifty at a removed site. Visits before the last day are closed, those over
// 150 days old purged. It also returns an Administrator's session.
func withVisits(tb testing.TB, n int, tuning store.Tuning) (*fixture, map[string]string) {
	tb.Helper()
	f := installOn(tb, true, func(path string) *store.Store {
		text, err := json.Marshal(tuning)
		if err == nil {
			err = os.WriteFile(filepath.Join(filepath.Dir(path), "database.json"), text, 0o600)
		}
		if err != nil {
			tb.Fatal(err)
		}
		return storetest.Open(tb, path, store.Open)
	})
	ctx := tb.Context()
	kiosks := map[string]store.Kiosk{"NYC": f.kiosk}
	for _, site := range []string{"STL", "OLD"} {
		k, _, err := f.store.CreateKiosk(ctx, site, "Lobby", f.now)
		if err != nil {
			tb.Fatal(err)
		}
		kiosks[site] = k
	}
	for i := n - 1; i >= 0; i-- {
		site := "NYC"
		switch {
		case i%50 == 7:
			site = "OLD"
		case i%5 == 1:
			site = "STL"
		}
		d := visit.Detail{
			VisitID: storetest.VisitID(i), Name: fmt.Sprintf("Guest Number%d", i), Company: fmt.Sprintf("Example Corp %d", i%300),
			Email: fmt.Sprintf("guest%d@example.com", i), Host: fmt.Sprintf("Host Number%d", i%40), Purpose: "Meeting", USPerson: i%3 == 0,
		}
		if _, err := f.store.CheckIn(ctx, kiosks[site], d, f.nda.SHA256, "", true, start.Add(-3*time.Duration(i)*time.Minute)); err != nil {
			tb.Fatal(err)
		}
	}
	for site := range kiosks {
		if _, err := f.store.AutoClose(ctx, site, start.Add(-24*time.Hour), f.now); err != nil {
			tb.Fatal(err)
		}
	}
	for {
		purged, err := f.store.Purge(ctx, start.Add(-150*24*time.Hour), f.now)
		if err != nil {
			tb.Fatal(err)
		}
		if purged == 0 {
			break
		}
	}
	return f, f.signIn()
}

// quick is a read-only fixture's tuning: synchronous NORMAL builds faster
// and changes nothing a read measures.
func quick() store.Tuning {
	tuning := store.DefaultTuning()
	tuning.Synchronous = "NORMAL"
	return tuning
}

// heapPeak samples the heap during a request: objects is the peak held by
// objects, live or not yet freed, and live the peak a collection found live,
// both above the starting use.
type heapPeak struct {
	stop          chan struct{}
	done          chan struct{}
	objects, live uint64
}

const (
	heapObjects = "/memory/classes/heap/objects:bytes"
	heapLive    = "/gc/heap/live:bytes"
)

func watchHeap() *heapPeak {
	p := &heapPeak{stop: make(chan struct{}), done: make(chan struct{})}
	samples := []metrics.Sample{{Name: heapObjects}, {Name: heapLive}}
	metrics.Read(samples)
	objects, live := samples[0].Value.Uint64(), samples[1].Value.Uint64()
	go func() {
		defer close(p.done)
		tick := time.NewTicker(200 * time.Microsecond)
		defer tick.Stop()
		for {
			metrics.Read(samples)
			p.objects = max(p.objects, samples[0].Value.Uint64()-min(objects, samples[0].Value.Uint64()))
			p.live = max(p.live, samples[1].Value.Uint64()-min(live, samples[1].Value.Uint64()))
			select {
			case <-p.stop:
				return
			case <-tick.C:
			}
		}
	}()
	return p
}

func (p *heapPeak) end() {
	close(p.stop)
	<-p.done
}

func cpuTime(tb testing.TB) time.Duration {
	var use syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &use); err != nil {
		tb.Fatal(err)
	}
	return time.Duration(use.Utime.Nano() + use.Stime.Nano())
}

// received counts what a client read of an export, and when the first byte
// arrived, without holding the file in memory.
type received struct {
	first        time.Duration
	bytes, lines int
}

// fetchExport downloads the export over a real connection, reading at most
// most bytes (-1 for all). It returns after the handler does, with how long
// that took after the client stopped reading.
func fetchExport(tb testing.TB, client *http.Client, server string, session map[string]string, ended <-chan struct{}, most int) (received, time.Duration) {
	tb.Helper()
	ctx, cancel := context.WithCancel(tb.Context())
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, "GET", server+"/admin/export.csv", nil)
	if err != nil {
		tb.Fatal(err)
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Accept-Encoding", "gzip")
	for name, value := range session {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	began := time.Now()
	resp, err := client.Do(r)
	if err != nil {
		tb.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Encoding") != "" {
		tb.Fatalf("GET /admin/export.csv: status %d, encoding %q, want 200 and none", resp.StatusCode, resp.Header.Get("Content-Encoding"))
	}
	var got received
	buf := make([]byte, 32<<10)
	for most < 0 || got.bytes < most {
		n, err := resp.Body.Read(buf)
		if n > 0 && got.bytes == 0 {
			got.first = time.Since(began)
		}
		got.bytes += n
		for _, c := range buf[:n] {
			if c == '\n' {
				got.lines++
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			tb.Fatal(err)
		}
	}
	left := time.Now()
	cancel()
	resp.Body.Close()
	<-ended
	return got, time.Since(left)
}

// BenchmarkExport measures exports of a small, typical and large record over
// a real connection: time to first and last byte, CPU time, allocations and
// added heap. "a client that leaves" reads 64 KB and disconnects; leave-ns is
// how long the handler then takes to return.
func BenchmarkExport(b *testing.B) {
	for _, n := range []int{20, 5000, 100000} {
		b.Run(fmt.Sprintf("%d visits", n), func(b *testing.B) {
			f, session := withVisits(b, n, quick())
			ended := make(chan struct{}, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer func() { ended <- struct{}{} }()
				f.handler.ServeHTTP(w, r)
			}))
			defer server.Close()
			client := server.Client()
			b.Run("the whole file", func(b *testing.B) {
				b.ReportAllocs()
				var first, cpu time.Duration
				var objects, live uint64
				for b.Loop() {
					b.StopTimer()
					runtime.GC()
					began := cpuTime(b)
					peak := watchHeap()
					b.StartTimer()
					got, _ := fetchExport(b, client, server.URL, session, ended, -1)
					b.StopTimer()
					peak.end()
					cpu += cpuTime(b) - began
					b.StartTimer()
					if got.lines != n+1 {
						b.Fatalf("the export has %d lines, want %d", got.lines, n+1)
					}
					first += got.first
					objects, live = max(objects, peak.objects), max(live, peak.live)
				}
				b.ReportMetric(float64(first.Nanoseconds())/float64(b.N), "first-byte-ns/op")
				b.ReportMetric(float64(cpu.Nanoseconds())/float64(b.N), "cpu-ns/op")
				b.ReportMetric(float64(objects), "peak-heap-bytes")
				b.ReportMetric(float64(live), "peak-live-bytes")
			})
			if n < 5000 {
				// The file is smaller than what the client reads.
				return
			}
			b.Run("a client that leaves", func(b *testing.B) {
				var leave time.Duration
				for b.Loop() {
					_, after := fetchExport(b, client, server.URL, session, ended, 64<<10)
					leave += after
				}
				b.ReportMetric(float64(leave.Nanoseconds())/float64(b.N), "leave-ns/op")
			})
		})
	}
}

// referenceExport is a second implementation of the export's specification,
// for comparing the handler's bytes with. A removed site has the first
// site's time zone.
func referenceExport(list []store.Visit, now *settings.Current) []byte {
	var b bytes.Buffer
	out := csv.NewWriter(&b)
	stamp := func(site string, t time.Time) string {
		if t.IsZero() {
			return ""
		}
		zone := now.Zone()
		if s, ok := now.Site(site); ok {
			zone = s.Zone
		}
		return t.In(zone).Format(time.RFC3339)
	}
	safe := func(value string) string {
		if value != "" && strings.ContainsRune("=+-@\t\r", rune(value[0])) {
			return "'" + value
		}
		return value
	}
	words := map[store.State]string{store.StateOpen: "On site", store.StateCheckedOut: "Checked out",
		store.StateClosedByStaff: "Closed by staff", store.StateClosedBySystem: "Closed by system"}
	_ = out.Write([]string{"visit id", "site", "checked in", "name", "company", "email", "host", "purpose",
		"US person", "NDA version", "state", "ended", "kiosk", "details purged"})
	for _, v := range list {
		us, purged := map[bool]string{true: "yes", false: "no"}[v.Detail.USPerson], "no"
		if v.Purged {
			us, purged = "", "yes"
		}
		_ = out.Write([]string{v.ID, v.Site, stamp(v.Site, v.CheckedIn),
			safe(v.Detail.Name), safe(v.Detail.Company), safe(v.Detail.Email), safe(v.Detail.Host), safe(v.Detail.Purpose),
			us, strconv.FormatInt(v.NDAVersion, 10), words[v.State], stamp(v.Site, v.Ended), strconv.FormatInt(v.KioskID, 10), purged})
	}
	out.Flush()
	return b.Bytes()
}

// The export matches the specification byte for byte: times in each site's
// zone (a removed site's in the first site's), newest first with ties by
// later check-in, formulas made safe. It declares its length so a client
// can tell a cut-off file, and the log records what was selected and sent.
func TestExportFileMatchesTheRecord(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	stl, _, err := f.store.CreateKiosk(ctx, "STL", "Lobby", f.now)
	if err != nil {
		t.Fatal(err)
	}
	old, _, err := f.store.CreateKiosk(ctx, "OLD", "Lobby", f.now)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []struct {
		n     int
		k     store.Kiosk
		d     visit.Detail
		at    time.Time
		where string
	}{
		{1, f.kiosk, visit.Detail{Name: "Zo\u00eb \u00d1\u00fa\u00f1ez \u674e", Company: "Acme, Inc.", Email: "zoe@example.com", Host: "Sam Host", Purpose: "Meeting"}, time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC), "a day of daylight saving time"},
		{2, f.kiosk, visit.Detail{Name: `Jane "JJ" Doe`, Company: "=SUM(A1:A9)", Host: "Sam Host", Purpose: "Meeting\nRoom 2", USPerson: true}, time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC), "a day of standard time"},
		{3, stl, visit.Detail{Name: " Leading Space", Company: "+Plus", Email: "-x@example.com", Host: "@Host", Purpose: "\tTabbed"}, start, "the same time as visit 4"},
		{4, f.kiosk, visit.Detail{Name: "Tie Same Time", Company: "Initech", Host: "Sam Host", Purpose: "Audit"}, start, "the same time as visit 3"},
		{5, old, visit.Detail{Name: "Old Site Guest", Company: "Umbrella", Host: "Sam Host", Purpose: "Delivery", USPerson: true}, time.Date(2026, 7, 4, 16, 0, 0, 0, time.UTC), "a site that is no longer configured"},
		{6, f.kiosk, visit.Detail{Name: "Purged Guest", Company: "Gone", Host: "Sam Host", Purpose: "Visit"}, time.Date(2026, 1, 15, 12, 0, 0, 0, time.UTC), "a visit whose details are purged"},
	} {
		v.d.VisitID = storetest.VisitID(v.n)
		if _, err := f.store.CheckIn(ctx, v.k, v.d, f.nda.SHA256, "", true, v.at); err != nil {
			t.Fatalf("check in visit %d, %s: %v", v.n, v.where, err)
		}
	}
	if _, err := f.store.AutoClose(ctx, "NYC", start.Add(-24*time.Hour), start.Add(-23*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.StaffCheckOut(ctx, storetest.VisitID(3), store.User{ID: 1, Name: "admin", Role: store.RoleAdministrator}, start.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := f.store.CheckOut(ctx, f.kiosk, storetest.VisitID(4), start.Add(-time.Hour), start.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Purge(ctx, time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC), start); err != nil {
		t.Fatal(err)
	}
	session := f.signIn()
	f.local("there", store.RoleHost, "STL")
	f.local("nowhere", store.RoleHost)

	reference := func(filter store.Filter) []byte {
		list, err := f.store.Visits(ctx, filter)
		if err != nil {
			t.Fatal(err)
		}
		return referenceExport(list, f.settings.Get())
	}
	for _, tt := range []struct {
		name, query, file string
		session           map[string]string
		filter            store.Filter
		rows              int
	}{
		{"every visit", "", "visits.csv", session, store.Filter{}, 6},
		{"one site", "?site=STL", "visits-STL.csv", session, store.Filter{Site: "STL"}, 1},
		{"two dates at a site", "?site=NYC&from=2026-11-01&to=2026-11-02", "visits-NYC-2026-11-01-2026-11-02.csv", session,
			store.Filter{Site: "NYC", From: time.Date(2026, 11, 1, 4, 0, 0, 0, time.UTC), To: time.Date(2026, 11, 3, 5, 0, 0, 0, time.UTC)}, 1},
		{"no visit", "?from=2027-01-01", "visits-2027-01-01.csv", session, store.Filter{From: time.Date(2027, 1, 1, 5, 0, 0, 0, time.UTC)}, 0},
		{"a Host of one site", "", "visits.csv", f.as("there"), store.Filter{Sites: []string{"STL"}}, 1},
		{"a Host of no site", "", "visits.csv", f.as("nowhere"), store.Filter{Sites: []string{}}, 0},
	} {
		f.logs.Reset()
		w := f.request("GET", "/admin/export.csv"+tt.query, tt.session, nil)
		want := reference(tt.filter)
		if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/csv; charset=utf-8" ||
			w.Header().Get("Content-Disposition") != `attachment; filename="`+tt.file+`"` ||
			w.Header().Get("Content-Length") != strconv.Itoa(len(want)) {
			t.Errorf("%s: GET /admin/export.csv%s: status %d, headers %v, want 200, text/csv, the file name %s and the length %d",
				tt.name, tt.query, w.Code, w.Header(), tt.file, len(want))
		}
		if !bytes.Equal(w.Body.Bytes(), want) {
			t.Errorf("%s: the export differs from the reference:\n%s\nwant:\n%s", tt.name, w.Body, want)
		}
		records, err := csv.NewReader(bytes.NewReader(w.Body.Bytes())).ReadAll()
		if err != nil || len(records) != tt.rows+1 {
			t.Errorf("%s: the export parses into %d records, error %v, want %d", tt.name, len(records), err, tt.rows+1)
		}
		for _, field := range []string{fmt.Sprintf(`"exported":%d`, tt.rows), fmt.Sprintf(`"written":%d`, tt.rows)} {
			if !strings.Contains(f.logs.String(), field) {
				t.Errorf("%s: the log line lacks %s: %s", tt.name, field, f.logs)
			}
		}
	}

	// The same file, read as a spreadsheet reads it.
	records, err := csv.NewReader(bytes.NewReader(f.request("GET", "/admin/export.csv", session, nil).Body.Bytes())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var order []string
	for _, r := range records[1:] {
		order = append(order, r[0][len(r[0])-1:])
	}
	if got := strings.Join(order, ","); got != "4,3,2,1,5,6" {
		t.Errorf("the export lists the visits in the order %s, want 4,3,2,1,5,6", got)
	}
	for i, want := range [][]string{
		{"4", "NYC", "2026-12-10T12:00:00-05:00", "Tie Same Time", "Initech", "", "Sam Host", "Audit", "no", "1", "Checked out", "2026-12-10T14:00:00-05:00"},
		{"3", "STL", "2026-12-10T11:00:00-06:00", " Leading Space", "'+Plus", "'-x@example.com", "'@Host", "'\tTabbed", "no", "1", "Closed by staff", "2026-12-10T12:00:00-06:00"},
		{"2", "NYC", "2026-11-02T07:00:00-05:00", `Jane "JJ" Doe`, "'=SUM(A1:A9)", "", "Sam Host", "Meeting\nRoom 2", "yes", "1", "Closed by system", "2026-12-09T13:00:00-05:00"},
		{"1", "NYC", "2026-10-31T08:00:00-04:00", "Zo\u00eb \u00d1\u00fa\u00f1ez \u674e", "Acme, Inc.", "zoe@example.com", "Sam Host", "Meeting", "no", "1", "Closed by system", "2026-12-09T13:00:00-05:00"},
		{"5", "OLD", "2026-07-04T12:00:00-04:00", "Old Site Guest", "Umbrella", "", "Sam Host", "Delivery", "yes", "1", "On site", ""},
		{"6", "NYC", "2026-01-15T07:00:00-05:00", "", "", "", "", "", "", "1", "Closed by system", "2026-12-09T13:00:00-05:00"},
	} {
		got := records[i+1]
		if row := append([]string{got[0][len(got[0])-1:]}, got[1:12]...); !slices.Equal(row, want) {
			t.Errorf("row %d: %q, want %q", i+1, row, want)
		}
	}
	if purged := records[6]; purged[13] != "yes" || records[1][13] != "no" {
		t.Errorf("the column details purged: %q for the purged visit and %q for another, want yes and no", purged[13], records[1][13])
	}
}

// brokenWriter accepts the first left bytes, then fails every write as a
// closed connection does, counting writes after the first failure.
type brokenWriter struct {
	*patientWriter
	left, after int
}

func (w *brokenWriter) Write(p []byte) (int, error) {
	if w.left <= 0 {
		w.after++
		return 0, errors.New("broken pipe")
	}
	n := min(len(p), w.left)
	w.left -= n
	w.ResponseRecorder.Write(p[:n])
	if n < len(p) {
		return n, errors.New("broken pipe")
	}
	return n, nil
}

// A failed connection stops the export. Its log line gives the rows
// selected, the rows sent in full and why the rest was not.
func TestExportStopsWhenTheConnectionFails(t *testing.T) {
	t.Parallel()
	f, session := withVisits(t, 2000, quick())
	r := httptest.NewRequest("GET", origin+"/admin/export.csv", nil)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for name, value := range session {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	f.logs.Reset()
	w := &brokenWriter{patientWriter: &patientWriter{ResponseRecorder: httptest.NewRecorder()}, left: 100 << 10}
	f.handler.ServeHTTP(w, r)
	if size, err := strconv.Atoi(w.Header().Get("Content-Length")); err != nil || size <= 100<<10 {
		t.Errorf("the export declares the length %q, want the length of the whole file, over 100 KB", w.Header().Get("Content-Length"))
	}
	if w.after != 0 {
		t.Errorf("the export wrote %d more times after the connection failed, want none", w.after)
	}
	logged := f.logs.String()
	written := regexp.MustCompile(`"written":(\d+)`).FindStringSubmatch(logged)
	if !strings.Contains(logged, `"exported":2000`) || written == nil || written[1] == "0" || written[1] == "2000" ||
		!strings.Contains(logged, `"stopped":"the connection failed"`) {
		t.Errorf("the log line of an export whose connection failed: %s, want \"exported\":2000, a number of rows written between 0 and 2000, and \"stopped\":\"the connection failed\"", logged)
	}
}

// smallBuffers gives each connection a 4 KB send buffer, so an unread
// response fills it within a few writes.
type smallBuffers struct{ net.Listener }

func (l smallBuffers) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if tcp, ok := c.(*net.TCPConn); ok {
		err = errors.Join(err, tcp.SetWriteBuffer(4096))
	}
	return c, err
}

// A stalled export client holds up nothing: a check-in and a purge with its
// checkpoint complete meanwhile, because the selecting read ended before the
// first byte was sent.
func TestExportStalledClientHoldsUpNoCheckpoint(t *testing.T) {
	t.Parallel()
	// A one-second checkpoint wait, not the default five, fails quickly.
	tuning := store.DefaultTuning()
	tuning.BusySeconds = 1
	f, session := withVisits(t, 600, tuning)
	ended := make(chan struct{})
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(ended)
		f.handler.ServeHTTP(w, r)
	}))
	server.Listener = smallBuffers{server.Listener}
	server.Start()
	defer server.Close()
	dialer := &net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if fault := c.Control(func(fd uintptr) {
			err = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4096)
		}); fault != nil {
			return fault
		}
		return err
	}}
	client := &http.Client{Transport: &http.Transport{DialContext: dialer.DialContext}}
	r, err := http.NewRequestWithContext(t.Context(), "GET", server.URL+"/admin/export.csv", nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for name, value := range session {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	// The client reads nothing more: the export waits on its connection.
	select {
	case <-ended:
		t.Fatal("the export ended while its client read nothing; the test needs one that waits")
	case <-time.After(100 * time.Millisecond):
	}
	ctx := t.Context()
	d := visit.Detail{VisitID: storetest.VisitID(100000), Name: "During Export", Company: "Acme", Host: "Sam Host", Purpose: "Meeting"}
	if _, err := f.store.CheckIn(ctx, f.kiosk, d, f.nda.SHA256, "", true, f.now); err != nil {
		t.Errorf("a check-in while a client stalls an export: %v", err)
	}
	if purged, err := f.store.Purge(ctx, start.Add(-12*time.Hour), f.now); err != nil || purged == 0 {
		t.Errorf("a purge while a client stalls an export: purged %d, error %v, want some and no error", purged, err)
	}
	resp.Body.Close()
	<-ended
	// Whatever the stalled export held up is done once it ends.
	if _, err := f.store.Purge(ctx, start.Add(-12*time.Hour), f.now); err != nil {
		t.Errorf("the purge after the stalled export ended: %v", err)
	}
}

// A sheet keeps every block but the last full, starts with 4 KB doubling,
// and gives later blocks the full size at once, bounding memory to about the
// export's size with few copies. The bytes come back as written.
func TestSheetBlocks(t *testing.T) {
	t.Parallel()
	short := &sheet{}
	short.Write(bytes.Repeat([]byte("a"), 100))
	short.Write(bytes.Repeat([]byte("b"), 100))
	if len(short.blocks) != 1 || cap(short.blocks[0]) != 4<<10 {
		t.Errorf("a sheet of 200 bytes: %d blocks, the first of capacity %d, want one of 4096", len(short.blocks), cap(short.blocks[0]))
	}

	second := &sheet{}
	second.Write(make([]byte, sheetBlock+1))
	if len(second.blocks) != 2 || cap(second.blocks[1]) != sheetBlock {
		t.Errorf("a sheet one byte over a block: %d blocks, the second of capacity %d, want two, the second of %d", len(second.blocks), cap(second.blocks[1]), sheetBlock)
	}

	var want []byte
	long := &sheet{}
	for i := range 3000 {
		line := []byte(fmt.Sprintf("row %d of a long export,with a few columns\n", i))
		want = append(want, line...)
		long.Write(line)
		long.endRow()
	}
	if got := bytes.Join(long.blocks, nil); !bytes.Equal(got, want) || long.size != len(want) {
		t.Fatalf("the sheet holds %d bytes (size %d), want the %d written, in order", len(got), long.size, len(want))
	}
	if blocks := (len(want) + sheetBlock - 1) / sheetBlock; len(long.blocks) != blocks {
		t.Errorf("a sheet of %d bytes has %d blocks, want %d", len(want), len(long.blocks), blocks)
	}
	for i, block := range long.blocks {
		if i < len(long.blocks)-1 && len(block) != sheetBlock {
			t.Errorf("block %d of %d holds %d bytes, want a full block of %d", i, len(long.blocks), len(block), sheetBlock)
		}
		if i > 0 && cap(block) != sheetBlock {
			t.Errorf("block %d has capacity %d, want %d from the start", i, cap(block), sheetBlock)
		}
	}
}

// unflushable cannot flush, as a middleware-wrapped writer may not; the
// export is still sent whole.
type unflushable struct{ w *httptest.ResponseRecorder }

func (u unflushable) Header() http.Header         { return u.w.Header() }
func (u unflushable) Write(p []byte) (int, error) { return u.w.Write(p) }
func (u unflushable) WriteHeader(status int)      { u.w.WriteHeader(status) }

func TestSheetSentThroughAWriterThatCannotFlush(t *testing.T) {
	t.Parallel()
	s := &sheet{}
	for i := range 3000 {
		fmt.Fprintf(s, "row %d,of an export larger than one block\n", i)
		s.endRow()
	}
	w := httptest.NewRecorder()
	sent, err := s.send(t.Context(), unflushable{w})
	if err != nil || sent != 3000 || !bytes.Equal(w.Body.Bytes(), bytes.Join(s.blocks, nil)) {
		t.Errorf("sent through a writer that cannot flush: %d rows, error %v, %d of %d bytes; want every row and no error", sent, err, w.Body.Len(), s.size)
	}
}
