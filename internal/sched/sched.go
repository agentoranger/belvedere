// Package sched is the service's only in-process scheduler. It runs every
// job once at startup and then runs all of them again on every tick.
//
// The scheduler needs nothing more because of how the jobs are written: each
// job brings its state up to date with the current time and is idempotent.
// A job with nothing to do detects that with one query, so there is no
// timetable. A job missed while the service was down is caught up by the run
// at startup, with no extra code.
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

// Guard runs a piece of work and returns a panic in it as an error, with the
// stack trace. Work that runs alongside request handling then fails on its
// own, and the service keeps running.
func Guard(work func() error) (err error) {
	defer func() {
		if fault := recover(); fault != nil {
			err = fmt.Errorf("panic: %v\n%s", fault, debug.Stack())
		}
	}()
	return work()
}

// Run runs the jobs now and at every tick until ctx is done. A job that
// fails, including by a panic, is logged and run again at the next tick. A
// failure never stops the other jobs.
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
