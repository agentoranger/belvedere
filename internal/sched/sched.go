// Package sched is the one in-process scheduler. It runs every job once at
// startup and then all of them again at every tick.
//
// That is the whole of it, because of how the jobs are written: each brings
// the state up to now and is safe to run twice. A job that has nothing to do
// finds that out with one query, so there is no timetable, and a job missed
// while the service was down is caught up by the run at startup with no
// extra code.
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
	// Run brings the job's state up to now.
	Run func(ctx context.Context, now time.Time) error
}

// Guard runs a piece of work and answers a panic in it as its error, with
// where it happened: work that runs beside the requests fails by itself, and
// the service goes on.
func Guard(work func() error) (err error) {
	defer func() {
		if fault := recover(); fault != nil {
			err = fmt.Errorf("panic: %v\n%s", fault, debug.Stack())
		}
	}()
	return work()
}

// Run runs the jobs now and at every tick until ctx is done. A job that
// fails, a panic included, is logged and run again at the next tick; it never
// stops the others.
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
