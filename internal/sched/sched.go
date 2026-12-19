// Package sched is the service's only in-process scheduler: it runs every job
// at startup and again on every tick. There is no timetable, because each job
// is idempotent and brings its state up to date with the current time; the
// startup run catches up whatever was missed while the service was down.
package sched

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"
)

// Job is one piece of periodic work.
type Job struct {
	Name string
	// Run brings the job's state up to date as of now.
	Run func(ctx context.Context, now time.Time) error
}

// Guard runs work and returns a panic in it as an error with the stack
// trace, so that background work fails alone and the service keeps running.
func Guard(work func() error) (err error) {
	defer func() {
		if fault := recover(); fault != nil {
			err = fmt.Errorf("panic: %v\n%s", fault, debug.Stack())
		}
	}()
	return work()
}

// Run runs the jobs now and at every tick until ctx is done. A failure,
// panics included, is logged and never stops the other jobs.
func Run(ctx context.Context, logger *slog.Logger, every time.Duration, jobs ...Job) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		now := time.Now()
		for _, job := range jobs {
			if ctx.Err() != nil {
				return
			}
			if err := Guard(func() error { return job.Run(ctx, now) }); err != nil && ctx.Err() == nil {
				logger.ErrorContext(ctx, "a scheduled job failed", slog.String("job", job.Name), slog.String("error", err.Error()))
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
