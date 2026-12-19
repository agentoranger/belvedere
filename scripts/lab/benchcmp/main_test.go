package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// header is the start of `go test -bench` output.
const header = "goos: linux\ngoarch: amd64\npkg: example.com/store\ncpu: Example CPU @ 3.00GHz\n"

// env is a bench-env line.
func env(gomaxprocs int, sqlite string) string {
	return fmt.Sprintf(`bench-env {"goos":"linux","goarch":"amd64","cpu":"Example CPU","gomaxprocs":%d,"go":"go1.27.5","sqlite":"%s","visits":5000}`, gomaxprocs, sqlite)
}

// output writes n runs of two benchmarks, whose times are base times
// scale, with a spread of a few percent that differs from run to run.
func output(n int, scale float64, extra string) string {
	var b strings.Builder
	b.WriteString(header)
	b.WriteString(extra)
	for i := range n {
		spread := 1 + float64(i%5-2)/100
		fmt.Fprintf(&b, "BenchmarkKiosk/a_check-in-16   \t     100\t%10.0f ns/op\t    2048 B/op\t      40 allocs/op\n", 450000*scale*spread)
		fmt.Fprintf(&b, "BenchmarkDashboard/today-16    \t     100\t%10.0f ns/op\t   12.00 rows/op\n", 1000000*scale*spread)
	}
	b.WriteString("PASS\nok  \texample.com/store\t12.3s\n")
	return b.String()
}

// compareTexts writes two files and runs the command on them.
func compareTexts(t *testing.T, base, candidate string, args ...string) (int, string) {
	t.Helper()
	dir := t.TempDir()
	files := []string{filepath.Join(dir, "base.txt"), filepath.Join(dir, "candidate.txt")}
	for i, text := range []string{base, candidate} {
		if text == "" {
			continue
		}
		if err := os.WriteFile(files[i], []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	status := run(append(args, files...), &stdout, &stderr)
	return status, stdout.String() + stderr.String()
}

func TestEqual(t *testing.T) {
	t.Parallel()
	status, out := compareTexts(t, output(10, 1, env(16, "3.54.1")+"\n"), output(10, 1, env(16, "3.54.1")+"\n"))
	if status != exitSame || !strings.Contains(out, "no regression") || strings.Contains(out, verdictRegression+"\n") {
		t.Errorf("status %d, output:\n%s", status, out)
	}
	if !strings.Contains(out, verdictInformation) {
		t.Errorf("rows/op is not reported as information:\n%s", out)
	}
}

func TestFaster(t *testing.T) {
	t.Parallel()
	status, out := compareTexts(t, output(10, 1, ""), output(10, 0.8, ""))
	if status != exitSame || !strings.Contains(out, verdictImprovement) {
		t.Errorf("status %d, output:\n%s", status, out)
	}
}

func TestSlower(t *testing.T) {
	t.Parallel()
	status, out := compareTexts(t, output(10, 1, ""), output(10, 1.2, ""), "-json")
	if status != exitRegression {
		t.Fatalf("status %d, output:\n%s", status, out)
	}
	var r report
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range r.Comparisons {
		if c.Bench == "BenchmarkKiosk/a_check-in" && c.Metric == "ns/op" {
			found = true
			if c.Verdict != verdictRegression || c.BaseN != 10 || c.CandN != 10 || math.Abs(c.Change-20) > 0.5 || c.P >= 0.05 {
				t.Errorf("the check-in: %+v", c)
			}
		}
		if c.Metric == "allocs/op" && c.Verdict != verdictSame {
			t.Errorf("the allocations did not change, and read %+v", c)
		}
	}
	if !found || r.Exit != exitRegression || r.Regressions != 2 {
		t.Errorf("%+v", r)
	}
}

// A change under the threshold is no regression, however significant, and
// a large change in too few samples is insufficient evidence.
func TestThresholdAndEvidence(t *testing.T) {
	t.Parallel()
	if status, out := compareTexts(t, output(10, 1, ""), output(10, 1.04, "")); status != exitSame {
		t.Errorf("a change of 4%% under the threshold of 5%%: status %d\n%s", status, out)
	}
	if status, out := compareTexts(t, output(10, 1, ""), output(10, 1.04, ""), "-threshold", "2"); status != exitRegression {
		t.Errorf("a change of 4%% over the threshold of 2%%: status %d\n%s", status, out)
	}
	status, out := compareTexts(t, output(2, 1, ""), output(2, 2, ""))
	if status != exitSame || !strings.Contains(out, verdictInsufficient) {
		t.Errorf("two samples: status %d\n%s", status, out)
	}
}

// Three runs on a side cannot reach p < 0.05: a change counts when every
// run of one side lies beyond every run of the other, and not when the
// runs overlap, however far apart the medians are.
func TestThreeRuns(t *testing.T) {
	t.Parallel()
	if status, out := compareTexts(t, output(3, 1, ""), output(3, 1.2, "")); status != exitRegression {
		t.Errorf("three runs, 20%% slower and apart: status %d\n%s", status, out)
	}
	if status, out := compareTexts(t, output(3, 1, ""), output(3, 0.8, "")); status != exitSame || !strings.Contains(out, verdictImprovement) {
		t.Errorf("three runs, 20%% faster and apart: status %d\n%s", status, out)
	}
	runs := func(times ...int) string {
		var b strings.Builder
		b.WriteString(header)
		for _, ns := range times {
			fmt.Fprintf(&b, "BenchmarkKiosk/a_check-in-16   \t     100\t%10d ns/op\n", ns)
		}
		return b.String() + "PASS\n"
	}
	if status, out := compareTexts(t, runs(100, 200, 300), runs(150, 250, 350)); status != exitSame || strings.Contains(out, verdictRegression+"\n") {
		t.Errorf("three runs that overlap, 25%% slower in the median: status %d\n%s", status, out)
	}
}

func TestMalformed(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{
		"BenchmarkKiosk/broken-16 \t 100 \t fast ns/op\n",
		"BenchmarkKiosk/broken-16 \t 100 \t 12 B/op\n",
		"bench-env {\"goos\": \n",
		"contention {\"requests\": {}}\n",
		"--- FAIL: BenchmarkKiosk/a_check-in\n",
	} {
		status, out := compareTexts(t, output(10, 1, ""), output(10, 1, bad))
		if status != exitUnusable || !strings.Contains(out, "problem: ") {
			t.Errorf("%q: status %d\n%s", bad, status, out)
		}
	}
}

func TestMissing(t *testing.T) {
	t.Parallel()
	// A file that does not exist, and one without a result.
	if status, out := compareTexts(t, output(10, 1, ""), ""); status != exitUnusable {
		t.Errorf("no candidate file: status %d\n%s", status, out)
	}
	if status, out := compareTexts(t, output(10, 1, ""), header+"PASS\n"); status != exitUnusable || !strings.Contains(out, "no benchmark result") {
		t.Errorf("no result: status %d\n%s", status, out)
	}
	// A benchmark on one side only is reported, and is not a regression.
	extra := output(10, 1, "")
	extra = strings.ReplaceAll(extra, "BenchmarkDashboard/today", "BenchmarkDashboard/tomorrow")
	status, out := compareTexts(t, output(10, 1, ""), extra)
	if status != exitSame || !strings.Contains(out, verdictMissingBase) || !strings.Contains(out, verdictMissingCand) {
		t.Errorf("a renamed benchmark: status %d\n%s", status, out)
	}
	if status, out := compareTexts(t, output(10, 1, ""), output(10, 1, ""), "-min", "0"); status != exitUnusable {
		t.Errorf("a bad flag: status %d\n%s", status, out)
	}
}

func TestIncompatibleEnvironment(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ base, candidate string }{
		{env(16, "3.54.1") + "\n", env(16, "3.53.0") + "\n"},
		{env(16, "3.54.1") + "\n", env(8, "3.54.1") + "\n"},
		{"", "cpu: Another CPU\n"},
		{env(16, "3.54.1") + "\n" + env(8, "3.54.1") + "\n", ""},
	} {
		status, out := compareTexts(t, output(10, 1, c.base), output(10, 1, c.candidate))
		if status != exitUnusable || !strings.Contains(out, "differ") && !strings.Contains(out, "incompatible") {
			t.Errorf("%q against %q: status %d\n%s", c.base, c.candidate, status, out)
		}
	}
	// GOMAXPROCS from the benchmarks' names.
	status, out := compareTexts(t, output(10, 1, ""), strings.ReplaceAll(output(10, 1, ""), "-16 ", "-8 "))
	if status != exitUnusable || !strings.Contains(out, "gomaxprocs") {
		t.Errorf("GOMAXPROCS 16 against 8: status %d\n%s", status, out)
	}
}

// The store's lines: a bench-env line that a benchmark printed between its
// name and its result, and the contention suite's lines.
func TestStoreLines(t *testing.T) {
	t.Parallel()
	text := header + "BenchmarkVisitsPage-16   \t" + env(16, "3.54.1") + "\n" +
		"     100\t    123456 ns/op\n" +
		`contention {"scenario":"stress","visits":5000,"requests":{"a tablet's request":{"n":800,"p50_ns":1000,"p95_ns":2000,"p99_ns":3000,"max_ns":9000}},"failures":0,"timeouts":0,"busy":0,"read_pool":{"wait_ns":500},"heap_peak_bytes":1000000,"wal_bytes":4096}` + "\n"
	r := parse(strings.NewReader(text), "store.txt")
	if len(r.problems) > 0 {
		t.Fatal(r.problems)
	}
	for _, c := range []struct {
		k    key
		want float64
	}{
		{key{"BenchmarkVisitsPage", "ns/op"}, 123456},
		{key{"contention/stress", "a tablet's request p99-ns"}, 3000},
		{key{"contention/stress", "read-pool-wait-ns"}, 500},
		{key{"contention/stress", "failures"}, 0},
	} {
		if got := r.samples[c.k]; len(got) != 1 || got[0] != c.want {
			t.Errorf("%v: %v, want %v", c.k, got, c.want)
		}
	}
	if got := strings.Join(r.env["sqlite"], ","); got != "3.54.1" {
		t.Errorf("the SQLite version: %q", got)
	}
}

func TestMannWhitney(t *testing.T) {
	t.Parallel()
	ten := func(from float64) []float64 {
		var v []float64
		for i := range 10 {
			v = append(v, from+float64(i))
		}
		return v
	}
	// Complete separation of 10 and 10 values: 2 of the C(20, 10) = 184,756
	// orderings are as extreme.
	if got, want := mannWhitney(ten(0), ten(100)), 2.0/184756; math.Abs(got-want) > 1e-12 {
		t.Errorf("separated: %g, want %g", got, want)
	}
	if got := mannWhitney(ten(0), ten(0.5)); got < 0.5 {
		t.Errorf("interleaved: %g, want a large p", got)
	}
	if got := mannWhitney([]float64{1, 1, 1}, []float64{1, 1, 1}); got != 1 {
		t.Errorf("all equal: %g, want 1", got)
	}
	// With ties, the normal approximation: all of one side above the other.
	a, b := []float64{40, 40, 40, 40, 40, 40, 40, 40, 40, 40}, []float64{41, 41, 41, 41, 41, 41, 41, 41, 41, 41}
	if got := mannWhitney(a, b); got >= 0.001 {
		t.Errorf("constant sides that differ: %g, want under 0.001", got)
	}
	if got := median([]float64{3, 1, 2, 10}); got != 2.5 {
		t.Errorf("median: %g", got)
	}
	if got := mad([]float64{1, 2, 3, 4, 100}); got != 1 {
		t.Errorf("mad: %g", got)
	}
}
