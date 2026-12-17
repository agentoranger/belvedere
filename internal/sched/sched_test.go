package sched

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// seen holds what the test's jobs record. The test reads it while the
// scheduler waits for its next tick.
type seen struct {
	mu       sync.Mutex
	runs     []time.Duration
	failures int
	logs     strings.Builder
}

func (s *seen) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.logs.Write(p)
}

func (s *seen) read() (runs []time.Duration, failures int, logs string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.runs...), s.failures, s.logs.String()
}

func TestRunExecutesJobsAtStartupAndEveryTick(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		s := &seen{}
		start := time.Now()

		done := make(chan struct{})
		go func() {
			defer close(done)
			Run(ctx, slog.New(slog.NewTextHandler(s, nil)), time.Minute,
				Job{Name: "fails", Run: func(context.Context, time.Time) error {
					s.mu.Lock()
					defer s.mu.Unlock()
					s.failures++
					return errors.New("no luck")
				}},
				Job{Name: "counts", Run: func(_ context.Context, now time.Time) error {
					s.mu.Lock()
					defer s.mu.Unlock()
					s.runs = append(s.runs, now.Sub(start))
					return nil
				}},
			)
		}()

		// The jobs run immediately, without waiting for the first tick.
		synctest.Wait()
		if runs, _, _ := s.read(); len(runs) != 1 || runs[0] != 0 {
			t.Fatalf("times of the job's runs at startup, measured from the start: %v, want one run at 0s", runs)
		}
		time.Sleep(3*time.Minute + time.Second)
		synctest.Wait()
		runs, failures, logs := s.read()
		if len(runs) != 4 || runs[3] != 3*time.Minute {
			t.Errorf("times of the job's runs after three minutes, measured from the start: %v, want four runs, the last at 3m0s", runs)
		}
		// A failing job is logged with its name, retried on every tick, and
		// does not stop the job that follows it.
		if failures != 4 || strings.Count(logs, "job=fails") != 4 || !strings.Contains(logs, "no luck") {
			t.Errorf("the failing job ran %d times, want 4, each logged with job=fails and the error \"no luck\"; log: %s", failures, logs)
		}

		cancel()
		<-done
		time.Sleep(5 * time.Minute)
		if runs, _, _ := s.read(); len(runs) != 4 {
			t.Errorf("the job ran after the context was canceled: run times %v, want four runs", runs)
		}
	})
}

// A job that panics is treated as a failed job: the log records where the
// panic happened, the jobs after it still run, and the next tick still runs.
func TestRunRecoversFromPanickingJob(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		s := &seen{}
		start := time.Now()
		done := make(chan struct{})
		go func() {
			defer close(done)
			Run(ctx, slog.New(slog.NewTextHandler(s, nil)), time.Minute,
				Job{Name: "panics", Run: func(context.Context, time.Time) error {
					panic("a job that cannot go on")
				}},
				Job{Name: "counts", Run: func(_ context.Context, now time.Time) error {
					s.mu.Lock()
					defer s.mu.Unlock()
					s.runs = append(s.runs, now.Sub(start))
					return nil
				}},
			)
		}()
		time.Sleep(90 * time.Second)
		synctest.Wait()
		runs, _, logs := s.read()
		if len(runs) != 2 {
			t.Errorf("the job after the panicking job ran %d times in 90 seconds, want 2", len(runs))
		}
		if strings.Count(logs, "a scheduled job failed") != 2 || !strings.Contains(logs, "job=panics") || !strings.Contains(logs, "a job that cannot go on") || !strings.Contains(logs, "sched_test.go") {
			t.Errorf("the log does not record the panicking job as expected (\"a scheduled job failed\" twice, job=panics, the panic value and sched_test.go): %s", logs)
		}
		cancel()
		<-done
	})
}
