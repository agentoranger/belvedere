// Command benchcmp compares two sets of benchmark runs, a base and a
// candidate, and says whether the candidate is slower. `scripts/lab/bench`
// runs it in the builder after it has run the store's benchmarks of both,
// alternately, several times each. It is not part of the check, and it
// never stores a baseline: both sides are measured in the same session.
//
//	benchcmp [-threshold PERCENT] [-alpha P] [-min N] [-json] BASE CANDIDATE
//
// BASE and CANDIDATE are the output of `go test -bench` with any number of
// runs in each (-count, or several runs one after the other). It also reads
// two kinds of lines that the store's tests print: `bench-env {...}`, the
// environment of a run, and `contention {...}`, a scenario of the
// contention suite, whose latencies and counts are compared like a
// benchmark's metrics.
//
// For every benchmark and metric it prints the number of samples on each
// side, their medians and median absolute deviations, the change of the
// median, and the p-value of a two-sided Mann-Whitney U test. A change is a
// regression or an improvement only when the test finds it significant
// (p below -alpha, or for samples too small to reach it, every sample of
// one side beyond every sample of the other) AND it is larger than
// -threshold. The threshold should be
// above the noise of the machine: compare two runs of the same revision
// (both sides the base) and look at the largest change it reports.
//
// The exit status is 0 when there is no regression, 1 when there is one,
// and 2 when the input cannot be used: a file that is missing or holds no
// result, a malformed line, a failed run, or environments that differ in
// what a timing depends on (the operating system, the architecture, the
// processor, GOMAXPROCS, the Go version, the SQLite version, the size of
// the fixture). A metric with fewer than -min samples on a side is reported
// as insufficient evidence and is neither a regression nor an improvement.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// The exit statuses.
const (
	exitSame       = 0
	exitRegression = 1
	exitUnusable   = 2
)

// run is the command with its arguments and outputs, so that the tests can
// call it.
func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("benchcmp", flag.ContinueOnError)
	flags.SetOutput(stderr)
	threshold := flags.Float64("threshold", 5, "the smallest change of a median, in percent, that counts")
	alpha := flags.Float64("alpha", 0.05, "the p-value under which a change is significant")
	least := flags.Int("min", 3, "the fewest samples on each side for a verdict")
	asJSON := flags.Bool("json", false, "print the comparison as JSON")
	if err := flags.Parse(args); err != nil {
		return exitUnusable
	}
	if flags.NArg() != 2 || *threshold < 0 || *alpha <= 0 || *alpha >= 1 || *least < 1 {
		fmt.Fprintln(stderr, "usage: benchcmp [-threshold PERCENT] [-alpha P] [-min N] [-json] BASE CANDIDATE")
		return exitUnusable
	}
	var sides [2]*runs
	var problems []string
	for i, name := range flags.Args() {
		file, err := os.Open(name)
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		sides[i] = parse(file, name)
		file.Close()
		problems = append(problems, sides[i].problems...)
	}
	result := report{Threshold: *threshold, Alpha: *alpha, Min: *least}
	if sides[0] != nil && sides[1] != nil {
		problems = append(problems, compatible(sides[0], sides[1])...)
		result.Comparisons = compare(sides[0], sides[1], *threshold, *alpha, *least)
	}
	result.Problems = problems
	result.Exit = exitSame
	for _, c := range result.Comparisons {
		if c.Verdict == verdictRegression {
			result.Regressions++
			result.Exit = exitRegression
		}
	}
	if len(problems) > 0 {
		result.Exit = exitUnusable
	}
	if *asJSON {
		text, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			fmt.Fprintln(stderr, err)
			return exitUnusable
		}
		fmt.Fprintf(stdout, "%s\n", text)
	} else {
		result.print(stdout)
	}
	return result.Exit
}

// runs is what one file holds.
type runs struct {
	// samples maps a benchmark and a metric to the values of each run.
	samples map[key][]float64
	// order is the order in which the keys first appeared.
	order []key
	// env holds the values of the environment that each run reported.
	env map[string][]string
	// results counts the result lines.
	results  int
	problems []string
}

// key names one metric of one benchmark.
type key struct {
	Bench, Metric string
}

func (r *runs) add(k key, v float64) {
	if _, seen := r.samples[k]; !seen {
		r.order = append(r.order, k)
	}
	r.samples[k] = append(r.samples[k], v)
}

func (r *runs) note(name, value string) {
	if value != "" && !slices.Contains(r.env[name], value) {
		r.env[name] = append(r.env[name], value)
	}
}

// benchLine is a result line of `go test -bench`: the name, the number of
// iterations, and pairs of a value and its unit.
var benchLine = regexp.MustCompile(`^(Benchmark\S+?)(?:-(\d+))?\s+(\d+)((?:\s+\S+\s+\S+)+)\s*$`)

// The prefixes of the store's own lines.
const (
	envPrefix        = "bench-env "
	contentionPrefix = "contention "
)

// parse reads one file. A benchmark that prints a line while it runs puts
// it between its name and its result, so a line with one of the store's
// prefixes inside it is split there and the name is joined to the result
// on the next line.
func parse(in io.Reader, name string) *runs {
	r := &runs{samples: map[key][]float64{}, env: map[string][]string{}}
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	pending := ""
	number := 0
	for scanner.Scan() {
		number++
		line := scanner.Text()
		where := fmt.Sprintf("%s:%d", name, number)
		for _, prefix := range []string{envPrefix, contentionPrefix} {
			if at := strings.Index(line, prefix); at >= 0 && strings.HasPrefix(strings.TrimSpace(line[at+len(prefix):]), "{") {
				r.special(prefix, line[at+len(prefix):], where)
				if before := strings.TrimSpace(line[:at]); strings.HasPrefix(before, "Benchmark") {
					pending = before
				}
				line = ""
				break
			}
		}
		if line == "" {
			continue
		}
		if pending != "" && !strings.HasPrefix(line, "Benchmark") && strings.TrimSpace(line) != "" {
			line = pending + "\t" + strings.TrimSpace(line)
		}
		if strings.HasPrefix(line, "Benchmark") {
			pending = ""
		}
		switch {
		case strings.HasPrefix(line, "goos: "), strings.HasPrefix(line, "goarch: "), strings.HasPrefix(line, "cpu: "):
			field, value, _ := strings.Cut(line, ": ")
			r.note(field, strings.TrimSpace(value))
		case strings.HasPrefix(line, "--- FAIL"), line == "FAIL", strings.HasPrefix(line, "FAIL\t"), strings.HasPrefix(line, "panic: "):
			r.problems = append(r.problems, where+": a run failed: "+line)
		case strings.HasPrefix(line, "Benchmark") && strings.ContainsAny(line, " \t"):
			r.benchmark(line, where)
		}
	}
	if err := scanner.Err(); err != nil {
		r.problems = append(r.problems, name+": "+err.Error())
	}
	if r.results == 0 && len(r.samples) == 0 {
		r.problems = append(r.problems, name+": no benchmark result")
	}
	return r
}

// benchmark reads a result line.
func (r *runs) benchmark(line, where string) {
	fields := strings.Fields(line)
	if len(fields) == 1 {
		// A name alone: the benchmark printed something else, or runs on.
		return
	}
	m := benchLine.FindStringSubmatch(line)
	if m == nil {
		r.problems = append(r.problems, where+": malformed result line: "+line)
		return
	}
	pairs := strings.Fields(m[4])
	values := map[string]float64{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v, err := strconv.ParseFloat(pairs[i], 64)
		if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			r.problems = append(r.problems, where+": malformed value "+pairs[i]+" in: "+line)
			return
		}
		values[pairs[i+1]] = v
	}
	if _, ok := values["ns/op"]; !ok {
		r.problems = append(r.problems, where+": no ns/op in: "+line)
		return
	}
	r.results++
	r.note("gomaxprocs", m[2])
	for _, unit := range slices.Sorted(func(yield func(string) bool) {
		for u := range values {
			if !yield(u) {
				return
			}
		}
	}) {
		r.add(key{m[1], unit}, values[unit])
	}
}

// special reads a bench-env or contention line.
func (r *runs) special(prefix, text, where string) {
	var fields map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(text)), &fields); err != nil {
		r.problems = append(r.problems, where+": malformed "+strings.TrimSpace(prefix)+" line: "+err.Error())
		return
	}
	if prefix == envPrefix {
		for _, name := range []string{"goos", "goarch", "cpu", "gomaxprocs", "go", "sqlite", "visits"} {
			if v, ok := fields[name]; ok {
				// The processor's model is named as /proc/cpuinfo names it,
				// which need not be how go test's header names it.
				if name == "cpu" {
					name = "cpu model"
				}
				r.note(name, fmt.Sprint(v))
			}
		}
		return
	}
	scenario, _ := fields["scenario"].(string)
	if scenario == "" {
		r.problems = append(r.problems, where+": a contention line without a scenario")
		return
	}
	if v, ok := fields["visits"]; ok {
		r.note("visits", fmt.Sprint(v))
	}
	r.results++
	bench := "contention/" + scenario
	requests, _ := fields["requests"].(map[string]any)
	for _, kind := range slices.Sorted(func(yield func(string) bool) {
		for k := range requests {
			if !yield(k) {
				return
			}
		}
	}) {
		l, _ := requests[kind].(map[string]any)
		for _, p := range []string{"p50_ns", "p95_ns", "p99_ns", "max_ns"} {
			if v, ok := l[p].(float64); ok {
				r.add(key{bench, kind + " " + strings.ReplaceAll(p, "_", "-")}, v)
			}
		}
	}
	for _, name := range []string{"failures", "timeouts", "busy", "heap_peak_bytes", "wal_bytes"} {
		if v, ok := fields[name].(float64); ok {
			r.add(key{bench, strings.ReplaceAll(name, "_", "-")}, v)
		}
	}
	if pool, ok := fields["read_pool"].(map[string]any); ok {
		if v, ok := pool["wait_ns"].(float64); ok {
			r.add(key{bench, "read-pool-wait-ns"}, v)
		}
	}
}

// compatible lists what makes the two sides' timings incomparable. A side
// that did not report a value is not held against the other: a base from
// before the bench-env line existed has only `go test`'s header.
func compatible(base, candidate *runs) []string {
	var problems []string
	for _, name := range []string{"goos", "goarch", "cpu", "cpu model", "gomaxprocs", "go", "sqlite", "visits"} {
		b, c := base.env[name], candidate.env[name]
		switch {
		case len(b) > 1:
			problems = append(problems, fmt.Sprintf("the base's runs differ in %s: %s", name, strings.Join(b, ", ")))
		case len(c) > 1:
			problems = append(problems, fmt.Sprintf("the candidate's runs differ in %s: %s", name, strings.Join(c, ", ")))
		case len(b) == 1 && len(c) == 1 && b[0] != c[0]:
			problems = append(problems, fmt.Sprintf("incompatible environments: %s is %s in the base and %s in the candidate", name, b[0], c[0]))
		}
	}
	return problems
}

// The verdicts.
const (
	verdictRegression   = "regression"
	verdictImprovement  = "improvement"
	verdictSame         = "no significant change"
	verdictInsufficient = "insufficient evidence"
	verdictMissingBase  = "missing in the base"
	verdictMissingCand  = "missing in the candidate"
	verdictInformation  = "information"
)

// comparison is one metric of one benchmark on both sides.
type comparison struct {
	Bench      string  `json:"benchmark"`
	Metric     string  `json:"metric"`
	BaseN      int     `json:"base_n"`
	BaseMedian float64 `json:"base_median"`
	BaseMAD    float64 `json:"base_mad"`
	CandN      int     `json:"candidate_n"`
	CandMedian float64 `json:"candidate_median"`
	CandMAD    float64 `json:"candidate_mad"`
	// Change is the change of the median in percent; P the p-value.
	Change  float64 `json:"change_percent"`
	P       float64 `json:"p"`
	Verdict string  `json:"verdict"`
}

// lowerIsBetter reports whether a smaller value of a metric is better: a
// time, a size, a count of allocations, waits or failures. Other metrics,
// such as the rows a benchmark returns, are shown and never judged.
func lowerIsBetter(metric string) bool {
	for _, s := range []string{"ns/op", "B/op", "allocs/op", "-ns", "ns-", "failures", "timeouts", "busy", "bytes"} {
		if strings.Contains(metric, s) {
			return true
		}
	}
	return false
}

func compare(base, candidate *runs, threshold, alpha float64, least int) []comparison {
	keys := slices.Clone(base.order)
	for _, k := range candidate.order {
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	var list []comparison
	for _, k := range keys {
		b, c := base.samples[k], candidate.samples[k]
		cmp := comparison{Bench: k.Bench, Metric: k.Metric, BaseN: len(b), CandN: len(c), P: 1}
		if len(b) > 0 {
			cmp.BaseMedian, cmp.BaseMAD = median(b), mad(b)
		}
		if len(c) > 0 {
			cmp.CandMedian, cmp.CandMAD = median(c), mad(c)
		}
		switch {
		case len(b) == 0:
			cmp.Verdict = verdictMissingBase
		case len(c) == 0:
			cmp.Verdict = verdictMissingCand
		default:
			cmp.Change = change(cmp.BaseMedian, cmp.CandMedian)
			cmp.P = mannWhitney(b, c)
			switch {
			case !lowerIsBetter(k.Metric):
				cmp.Verdict = verdictInformation
			case len(b) < least || len(c) < least:
				cmp.Verdict = verdictInsufficient
			case significant(b, c, cmp.P, alpha) && cmp.Change > threshold:
				cmp.Verdict = verdictRegression
			case significant(b, c, cmp.P, alpha) && cmp.Change < -threshold:
				cmp.Verdict = verdictImprovement
			default:
				cmp.Verdict = verdictSame
			}
		}
		list = append(list, cmp)
	}
	return list
}

// significant reports whether two samples differ: their p-value is below
// alpha, or they are so small that even the strongest result cannot reach
// alpha and every sample of one lies beyond every sample of the other. With
// three runs on each side the smallest two-sided p-value is 0.1, so
// complete separation is the most three runs can show; the threshold, set
// above the machine's noise, then decides whether the change matters.
func significant(a, b []float64, p, alpha float64) bool {
	if p < alpha {
		return true
	}
	ways := 1.0 // the number of ways to choose len(a) of all the samples
	for i := 1; i <= len(a); i++ {
		ways = ways * float64(len(b)+i) / float64(i)
	}
	if 2/ways < alpha {
		return false
	}
	return slices.Max(a) < slices.Min(b) || slices.Max(b) < slices.Min(a)
}

// change is the change from a to b in percent. From zero, any rise is
// infinite, which JSON cannot hold, so it is reported as 100%.
func change(a, b float64) float64 {
	switch {
	case a == b:
		return 0
	case a == 0:
		return 100
	}
	return (b - a) / a * 100
}

func median(values []float64) float64 {
	s := slices.Sorted(slices.Values(values))
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

// mad is the median absolute deviation from the median: a spread that one
// outlier does not move.
func mad(values []float64) float64 {
	m := median(values)
	deviations := make([]float64, len(values))
	for i, v := range values {
		deviations[i] = math.Abs(v - m)
	}
	return median(deviations)
}

// mannWhitney returns the two-sided p-value of the Mann-Whitney U test of
// two samples: the probability, if both came from one distribution, of a U
// as far from its middle as the one observed. Without ties and with small
// samples it counts the exact distribution of U; otherwise it uses the
// normal approximation with the correction for ties and for continuity.
func mannWhitney(a, b []float64) float64 {
	n1, n2 := len(a), len(b)
	type ranked struct {
		v     float64
		first bool
	}
	all := make([]ranked, 0, n1+n2)
	for _, v := range a {
		all = append(all, ranked{v, true})
	}
	for _, v := range b {
		all = append(all, ranked{v, false})
	}
	slices.SortFunc(all, func(x, y ranked) int {
		switch {
		case x.v < y.v:
			return -1
		case x.v > y.v:
			return 1
		}
		return 0
	})
	// Equal values share the mean of their ranks.
	var rankSum, tieTerm float64
	ties := false
	for i := 0; i < len(all); {
		j := i
		for j < len(all) && all[j].v == all[i].v {
			j++
		}
		rank := float64(i+j+1) / 2
		for k := i; k < j; k++ {
			if all[k].first {
				rankSum += rank
			}
		}
		if t := float64(j - i); t > 1 {
			ties = true
			tieTerm += t*t*t - t
		}
		i = j
	}
	u := rankSum - float64(n1*(n1+1))/2
	if u > float64(n1*n2)/2 {
		u = float64(n1*n2) - u
	}
	if !ties && n1 <= 50 && n2 <= 50 {
		return math.Min(1, 2*exactLower(n1, n2, int(u)))
	}
	n := float64(n1 + n2)
	variance := float64(n1*n2) / 12 * ((n + 1) - tieTerm/(n*(n-1)))
	if variance == 0 {
		// Every value on both sides is the same.
		return 1
	}
	z := (float64(n1*n2)/2 - u - 0.5) / math.Sqrt(variance)
	if z < 0 {
		z = 0
	}
	return math.Min(1, math.Erfc(z/math.Sqrt2))
}

// exactLower is the probability that U is at most u for samples of n1 and
// n2 values without ties: the share of the orderings of the values that
// give such a U.
func exactLower(n1, n2, u int) float64 {
	// ways[i][j][k] is the number of orderings of i and j values with U = k;
	// it is kept as two rows of j and k, for i-1 and i.
	most := n1 * n2
	prev := make([][]float64, n2+1)
	for j := range prev {
		prev[j] = make([]float64, most+1)
		prev[j][0] = 1
	}
	for i := 1; i <= n1; i++ {
		cur := make([][]float64, n2+1)
		for j := range cur {
			cur[j] = make([]float64, most+1)
		}
		cur[0][0] = 1
		for j := 1; j <= n2; j++ {
			for k := 0; k <= i*j; k++ {
				// The largest value is from the first sample, which then
				// exceeds all j values of the second, or from the second.
				if k >= j {
					cur[j][k] += prev[j][k-j]
				}
				cur[j][k] += cur[j-1][k]
			}
		}
		prev = cur
	}
	var below, total float64
	for k, w := range prev[n2] {
		total += w
		if k <= u {
			below += w
		}
	}
	return below / total
}

// report is the whole comparison.
type report struct {
	Threshold   float64      `json:"threshold_percent"`
	Alpha       float64      `json:"alpha"`
	Min         int          `json:"min_samples"`
	Comparisons []comparison `json:"comparisons"`
	Problems    []string     `json:"problems"`
	Regressions int          `json:"regressions"`
	Exit        int          `json:"exit"`
}

func (r report) print(w io.Writer) {
	for _, p := range r.Problems {
		fmt.Fprintf(w, "problem: %s\n", p)
	}
	if len(r.Comparisons) > 0 {
		fmt.Fprintf(w, "%-58s %-18s %5s %13s %7s %5s %13s %7s %8s %7s  %s\n",
			"benchmark", "metric", "n", "base", "+-", "n", "candidate", "+-", "change", "p", "verdict")
	}
	largest, at := 0.0, ""
	for _, c := range r.Comparisons {
		spread := func(m, d float64) string {
			if m == 0 {
				return "-"
			}
			return fmt.Sprintf("%.1f%%", d/m*100)
		}
		fmt.Fprintf(w, "%-58s %-18s %5d %13s %7s %5d %13s %7s %7.1f%% %7.3f  %s\n",
			cut(c.Bench, 58), cut(c.Metric, 18), c.BaseN, number(c.BaseMedian), spread(c.BaseMedian, c.BaseMAD),
			c.CandN, number(c.CandMedian), spread(c.CandMedian, c.CandMAD), c.Change, c.P, c.Verdict)
		if c.BaseN > 0 && c.CandN > 0 && lowerIsBetter(c.Metric) && math.Abs(c.Change) > math.Abs(largest) {
			largest, at = c.Change, c.Bench+" "+c.Metric
		}
	}
	if at != "" {
		fmt.Fprintf(w, "the largest change of a median: %.1f%% (%s)\n", largest, at)
	}
	switch r.Exit {
	case exitSame:
		fmt.Fprintf(w, "no regression over %.0f%% at p < %g\n", r.Threshold, r.Alpha)
	case exitRegression:
		fmt.Fprintf(w, "%d regressions over %.0f%% at p < %g\n", r.Regressions, r.Threshold, r.Alpha)
	default:
		fmt.Fprintln(w, "the input cannot be used: see the problems above")
	}
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-3] + "..."
}

// number prints a value with up to four significant digits.
func number(v float64) string {
	if v == 0 {
		return "0"
	}
	return strconv.FormatFloat(v, 'g', 4, 64)
}
