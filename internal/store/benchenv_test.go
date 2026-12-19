package store

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// The environment of a benchmark run is printed once per test process, as
// one line that starts with "bench-env " and holds JSON, so that
// scripts/lab/benchcmp can refuse to compare runs that were not made under
// the same conditions. The same facts are logged in words.

var benchEnvOnce sync.Once

// logEnv prints the environment of the run, the first time a benchmark
// calls it, from the store the benchmark uses.
func logEnv(b *testing.B, s *Store) {
	b.Helper()
	benchEnvOnce.Do(func() {
		env, err := benchEnv(b.Context(), s, scaleSize(b))
		if err != nil {
			b.Fatalf("read the environment of the run: %v", err)
		}
		text, err := json.Marshal(env)
		if err != nil {
			b.Fatal(err)
		}
		fmt.Printf("bench-env %s\n", text)
		b.Logf("environment: Go %s, GOMAXPROCS %d, %s, SQLite %s, memory limit %s, %s at %s, scaled fixture of %d visits",
			env["go"], env["gomaxprocs"], env["cpu"], env["sqlite"], env["memory_limit"], env["filesystem"], env["tmpdir"], env["visits"])
	})
}

// benchEnv collects the facts a comparison depends on: the platform, the
// processor and its limits, the filesystem of the temporary directory, the
// SQLite library and the settings both handles have in effect, and the size
// of the fixture.
func benchEnv(ctx context.Context, s *Store, visits int) (map[string]any, error) {
	env := map[string]any{
		"goos":         runtime.GOOS,
		"goarch":       runtime.GOARCH,
		"go":           runtime.Version(),
		"gomaxprocs":   runtime.GOMAXPROCS(0),
		"numcpu":       runtime.NumCPU(),
		"cpu":          cpuModel(),
		"memory_limit": memoryLimit(),
		"tmpdir":       os.TempDir(),
		"filesystem":   filesystemOf(os.TempDir()),
		"visits":       visits,
		"tuning":       s.tuning,
		"rev":          os.Getenv("BELVEDERE_BENCH_REV"),
		"readers":      os.Getenv("BELVEDERE_READERS"),
		"cache_mb":     os.Getenv("BELVEDERE_CACHE_MB"),
	}
	var version string
	if err := s.write.QueryRowContext(ctx, "SELECT sqlite_version()").Scan(&version); err != nil {
		return nil, err
	}
	env["sqlite"] = version
	rows, err := s.write.QueryContext(ctx, "PRAGMA compile_options")
	options, err := collect(rows, err, scanText)
	if err != nil {
		return nil, err
	}
	env["compile_options"] = options
	if env["writer"], err = pragmas(ctx, s.write); err != nil {
		return nil, err
	}
	if env["reader"], err = pragmas(ctx, s.read); err != nil {
		return nil, err
	}
	facts, err := s.Database(ctx)
	if err != nil {
		return nil, err
	}
	env["db_bytes"], env["wal_bytes"], env["page_size"] = facts.Size, facts.Log, facts.PageSize
	var events, details, users int64
	if err := s.read.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM event), (SELECT COUNT(*) FROM visitor_detail),
		(SELECT COUNT(*) FROM user)`).Scan(&events, &details, &users); err != nil {
		return nil, err
	}
	env["events"], env["details"], env["users"] = events, details, users
	return env, nil
}

// pragmas reads the connection-local settings of one connection of a
// handle, as SQLite reports them, which shows that the DSN's options were
// applied.
func pragmas(ctx context.Context, db queryer) (map[string]string, error) {
	values := map[string]string{}
	for _, name := range []string{"journal_mode", "synchronous", "busy_timeout", "cache_size", "foreign_keys",
		"secure_delete", "wal_autocheckpoint", "query_only", "temp_store", "mmap_size", "locking_mode",
		"cache_spill", "automatic_index"} {
		var value any
		if err := db.QueryRowContext(ctx, "PRAGMA "+name).Scan(&value); err != nil {
			return nil, fmt.Errorf("PRAGMA %s: %w", name, err)
		}
		values[name] = fmt.Sprint(value)
	}
	return values, nil
}

// cpuModel is the processor's model name from /proc/cpuinfo, or "unknown".
func cpuModel() string {
	file, err := os.Open("/proc/cpuinfo")
	if err != nil {
		return "unknown"
	}
	defer file.Close()
	lines := bufio.NewScanner(file)
	for lines.Scan() {
		if name, value, ok := strings.Cut(lines.Text(), ":"); ok && strings.TrimSpace(name) == "model name" {
			return strings.TrimSpace(value)
		}
	}
	return "unknown"
}

// memoryLimit is the cgroup's memory limit in bytes, "max" for none, or
// "unknown" where it cannot be read.
func memoryLimit() string {
	text, err := os.ReadFile("/sys/fs/cgroup/memory.max")
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(text))
}

// filesystemOf is the type of the filesystem that holds a directory: that
// of the longest mount point in /proc/self/mounts that contains it.
func filesystemOf(dir string) string {
	text, err := os.ReadFile("/proc/self/mounts")
	if err != nil {
		return "unknown"
	}
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	kind, longest := "unknown", -1
	for line := range strings.Lines(string(text)) {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		point := fields[1]
		if (dir == point || strings.HasPrefix(dir, strings.TrimSuffix(point, "/")+"/")) && len(point) > longest {
			kind, longest = fields[2], len(point)
		}
	}
	return kind
}
