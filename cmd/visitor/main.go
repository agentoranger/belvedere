// Command visitor is the visitor check-in kiosk: one binary that serves the
// kiosk page, the admin pages and the API, and owns the SQLite database. This
// package only wires the parts together; the design is docs/DESIGN.md.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	// Alpine installs no time zone database; without one a site's midnight
	// cannot be computed.
	_ "time/tzdata"

	"github.com/agentoranger/belvedere/internal/acme"
	"github.com/agentoranger/belvedere/internal/admin"
	"github.com/agentoranger/belvedere/internal/apply"
	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/caddy"
	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/kiosk"
	"github.com/agentoranger/belvedere/internal/logfile"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/notify"
	"github.com/agentoranger/belvedere/internal/sched"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
	frontend "github.com/agentoranger/belvedere/web"
)

// version and commit are set by the build with -ldflags. Together they form
// the build version: the health route reports it, the static files are served
// under it, and a kiosk page rendered by a different build reloads itself.
var (
	version = "dev"
	commit  = "none"
)

func main() {
	build := version + "-" + commit
	name, ok := command(os.Args[1:], os.Geteuid() == 0)
	switch {
	case !ok:
		usage()
	case name == "version":
		fmt.Println(build)
	case name == "system":
		os.Exit(apply.Main(os.Args))
	case name == "caddy":
		os.Exit(caddy.Main(os.Args[2:]))
	case name == "acme":
		if err := acme.Run(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "visitor acme:", err)
			os.Exit(1)
		}
	default:
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		// After the first signal, a second one ends the process immediately.
		context.AfterFunc(ctx, stop)
		logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
		err := run(ctx, logger, os.Getenv, build, wiring{
			socket:  system.Socket,
			data:    apply.Production.Data,
			answers: apply.Production.Answers,
			log:     apply.Production.Log,
			open:    store.Open,
			free:    func() (uint64, error) { return freeSpace(apply.Production.Data) },
		})
		if err != nil {
			logger.Error("the service stopped", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}
}

// command returns the command the arguments name ("" for the service), and
// false for a refused line. Only the root job ("system", which cron starts
// every minute) runs as root. The service, "acme" and "caddy" refuse root:
// a root service would take over the running service's socket and open its
// database a second time, and the other two are started as users of their
// own, because they handle what comes from outside.
func command(words []string, root bool) (string, bool) {
	switch {
	case len(words) == 0:
		return "", !root
	case !known(words):
		return "", false
	case words[0] == "version", words[0] == "system", !root:
		return words[0], true
	}
	return "", false
}

// longer holds the lines of more than one word, with the least and the most
// words that may follow. "system watch" is the root job's second process, and
// the update run uses the others.
var longer = map[string][2]int{
	"system watch": {0, 0}, "system verify": {0, 1}, "system module": {1, 1},
	"caddy release": {0, 1}, "caddy unchanged": {0, 0}, "caddy newest": {1, 1}, "caddy compatible": {1, 1}, "caddy own": {1, 1},
}

// known reports whether the words are a whole line, so that a mistyped one is
// not run as the command it starts with.
func known(words []string) bool {
	if len(words) == 1 {
		return words[0] == "version" || words[0] == "system" || words[0] == "acme"
	}
	more, found := longer[words[0]+" "+words[1]]
	return found && len(words)-2 >= more[0] && len(words)-2 <= more[1]
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: visitor                          the service, as its own user and never as root
       visitor version                  the build
       visitor system                   the root job, which cron starts each minute
       visitor system verify            why the web server does not serve its settings, or nothing
       visitor system verify PROGRAM    whether that build of Caddy fits them
       visitor system module GOROOT     the validated FIPS module that this Go has
       visitor acme                     a certificate order, which the root job starts as visitor-acme

The update run starts these as visitor-build, in the folder where it builds Caddy:
       visitor caddy release [RUNNING]   the release to build
       visitor caddy unchanged           whether the running build still has the newest modules
       visitor caddy newest VERSION      the newest modules
       visitor caddy compatible VERSION  the newest that compile, when those did not
       visitor caddy own VERSION         the modules that the release names itself
`)
	os.Exit(2)
}

// wiring is what differs between the service in production and a test of
// it: file locations, the password work factor, the database driver (a test
// one fails chosen statements) and the free disk space.
type wiring struct {
	socket  string      // the Unix socket Caddy connects to
	data    string      // the data directory, which contains the database
	answers string      // the folder of root's responses and the update run's result
	log     logfile.Log // the file the supervisor writes the service's lines to
	// passwords' zero value uses the full work factor.
	passwords auth.Passwords
	open      func(ctx context.Context, path string) (*store.Store, error)
	// free returns the disk space left for the data directory, in bytes.
	free func() (uint64, error)
}

// run is the whole service. It returns when ctx is done and everything has
// shut down, or immediately with the reason the service cannot start.
func run(ctx context.Context, logger *slog.Logger, getenv func(string) string, build string, p wiring) error {
	began := time.Now()
	// A stored file or value that did not load is logged and never prevents
	// startup: what it configured stays off or at its default.
	faulty := func(fault error, message string) {
		if fault != nil {
			logger.Error(message, slog.String("error", fault.Error()))
		}
	}

	root, err := os.OpenRoot(p.data)
	if err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	defer root.Close()

	// Only one service runs on a data directory: a second would open the
	// database beside the first, take its socket and run the jobs twice.
	held, err := exclusive(ctx, logger, root, time.Second)
	if err != nil || held == nil {
		return err
	}
	defer held.Close()

	// Startup is the only code that replaces the database: a staged restore
	// or reset is put in place first, and its log line names the
	// Administrator and both chain heads. A staged database that cannot be
	// applied is discarded and the current one stays.
	path := filepath.Join(p.data, "visitor.db")
	replaced, err := store.ApplyPending(ctx, path, time.Now())
	switch {
	case err != nil && replaced != nil:
		logger.Error("a staged restore or reset was applied, but its staged files could not be removed", slog.String("error", err.Error()))
	case err != nil:
		logger.Error("a staged restore or reset was not applied", slog.String("error", err.Error()))
	}
	if replaced != nil {
		logger.Warn("the database was replaced", slog.String("by", string(replaced.Kind)), slog.String("admin", replaced.By),
			slog.Int64("replaced_event", replaced.Replaced.Seq), slog.String("replaced_head", replaced.Replaced.Hash),
			slog.Int64("event", replaced.Head.Seq), slog.String("head", replaced.Head.Hash))
		if replaced.Unread != nil {
			logger.Error("the replaced database could not be read: the new record does not name its chain head, or the kiosks must enroll again",
				slog.String("error", replaced.Unread.Error()))
		}
	}

	// Open runs the migrations. The record is verified by the scheduler's
	// first job, once the service serves.
	db, err := p.open(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(); err != nil {
			logger.Error("closing the database", slog.String("error", err.Error()))
		}
	}()
	faulty(db.TuningFault(), "the stored database tuning could not be loaded, and the defaults are in use")
	// A record whose chain lacks the NDA texts gets events for them now.
	if texts, err := db.RecordNDAs(ctx, time.Now()); err != nil {
		logger.Error("the published NDA texts were not added to the chain", slog.String("error", err.Error()))
	} else if texts > 0 {
		logger.Info("the published NDA texts were added to the chain", slog.Int("texts", texts))
	}
	alerts := &web.Alerts{Logger: logger}

	library, err := media.Open(root)
	if err != nil {
		return err
	}
	faulty(library.Fault(), "a stored logo or background was not loaded")
	// A settings file, if present, fills in any setting not set yet.
	live, err := settings.Load(ctx, db, build, library)
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	faulty(live.Fault(), "a site's stored time zone could not be loaded, and the site's day follows UTC until a time zone is entered again")
	took, wrong := live.Seed(ctx, getenv)
	if len(took) > 0 {
		logger.Info("settings imported from the settings file", slog.Any("taken", took))
	}
	for _, err := range wrong {
		logger.Error("a value in the settings file was rejected", slog.String("error", err.Error()))
	}

	if err := firstUser(ctx, logger, root, db, p.passwords); err != nil {
		return err
	}

	registration, err := m365.Open(m365.Options{Root: root})
	if err != nil {
		return err
	}
	faulty(registration.Fault(), "the stored Microsoft 365 registration could not be loaded")

	// Incomplete sign-in settings turn both sources off; local accounts can
	// still sign in.
	sources, err := auth.New(auth.Options{Root: root, M365: registration, Redirect: func() string { return live.Get().Callback() }})
	if err != nil {
		return err
	}
	faulty(sources.Fault(), "the stored sign-in source settings could not be loaded, and both sources are off")

	// Email takes the organization's name, accent and logo at sending time.
	// Incomplete settings turn email off, and its alert stays raised until
	// the Notifications page is saved.
	mail, err := email.Open(email.Options{Root: root, M365: registration, Templates: frontend.Templates, Look: func() email.Look {
		now := live.Get()
		return email.Look{Organization: now.Organization, Accent: now.Theme.Light.Accent, Logo: library.Read(media.Logo, email.MaxLogo)}
	}})
	if err != nil {
		return err
	}
	faulty(mail.Fault(), "the stored email settings could not be loaded, and email is off")

	// Each forwarded line carries this installation's host name. Incomplete
	// auditing settings forward and write nothing.
	auditing, err := audit.Open(audit.Options{Root: root, Log: p.log, Began: began, Store: db, M365: registration, Logger: logger,
		Host: func() string {
			if address := live.Get().Address; address != nil {
				return address.Hostname()
			}
			name, _ := os.Hostname()
			return name
		},
		Alert: func(failing bool) { alerts.Set(web.SharePointFailed, failing) },
		Away:  func(failing bool) { alerts.Set(web.SyslogFailed, failing) }})
	if err != nil {
		return err
	}
	// Forwarding outlasts everything started below, so that it sends their
	// last lines too, and also why a start before this one failed.
	forwarding, stop := context.WithCancel(context.WithoutCancel(ctx))
	var sender sync.WaitGroup
	sender.Go(func() { auditing.Forward(forwarding) })
	defer sender.Wait()
	defer stop()
	// The alert of each destination that was on stays raised until the
	// Auditing page is saved.
	faulty(auditing.Fault(), "the stored auditing settings could not be loaded: the log is not forwarded and no visit is written to SharePoint")
	// What came with a restore or reset is not written to SharePoint.
	if replaced != nil {
		if err := auditing.Skip(ctx); err != nil {
			return err
		}
	}

	// The backup time of day is in the first site's current time zone.
	backups, err := backup.New(backup.Options{Root: root, Snapshot: db.Snapshot, Zone: func() *time.Location { return live.Get().Zone() }})
	if err != nil {
		return err
	}
	alerts.Set(web.BackupFailed, backups.Failed())

	// Requests to root go through a folder in the data directory; root's
	// responses come back in p.answers.
	desk, err := system.Open(root, p.answers)
	if err != nil {
		return err
	}

	// A restore or reset ends this run; the supervisor restarts the service,
	// whose startup puts the new database in place.
	ctx, restart := context.WithCancel(ctx)
	defer restart()

	// An alert's text comes from the staff pages, which are created later.
	var adminRoutes *admin.Handler
	telling, err := notify.New(notify.Options{Store: db, Mail: mail, M365: registration, Settings: live, Alerts: alerts, Logger: logger, Now: time.Now,
		Words: func(code string) string { return adminRoutes.AlertSays(code) }})
	if err != nil {
		return err
	}
	// No arrival and no alert that came with a restore or reset is notified.
	// A message still owed about an expected guest is sent.
	if replaced != nil {
		if err := telling.Skip(ctx); err != nil {
			return err
		}
	}

	kioskRoutes, err := kiosk.New(kiosk.Options{
		Store:     db,
		Arrived:   telling.Arrived,
		Settings:  live,
		Now:       time.Now,
		Version:   build,
		Templates: frontend.Templates,
		Icon:      frontend.Icon,
	})
	if err != nil {
		return err
	}
	adminRoutes, err = admin.New(admin.Options{
		Store:     db,
		Sources:   sources,
		M365:      registration,
		Mail:      mail,
		Audit:     auditing,
		Log:       p.log,
		Told:      telling.Wake,
		Owed:      telling.Arrived,
		Teams:     telling.TeamsOn,
		Missed:    telling.Missed,
		Rejected:  telling.Rejected,
		Passwords: p.passwords,
		Backup:    backups,
		System:    desk,
		Restart:   restart,
		Settings:  live,
		Alerts:    alerts,
		Now:       time.Now,
		Version:   build,
		Templates: frontend.Templates,
		Icon:      frontend.Icon,
	})
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	kioskRoutes.Register(mux)
	adminRoutes.Register(mux)
	mux.Handle(web.StaticPattern, web.Static(build, frontend.Static))
	mux.Handle(web.LookPattern, web.Styles(frontend.Static, func() web.Sheets { return live.Get().Sheets() }))
	mux.Handle(media.Pattern, library)
	mux.Handle(web.HealthPattern, web.Health{Version: build, Alerts: alerts, Writable: db.Writable, NDA: db.CurrentNDADigest,
		Look: func() string { return live.Get().Look }})
	server := &http.Server{
		Handler:           web.Stack(logger, admin.Bodies(), mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	// Remove the socket left by a run that did not shut down cleanly.
	if err := os.Remove(p.socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("socket: %w", err)
	}
	listener, err := net.Listen("unix", p.socket)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	// Only the service and Caddy can reach the socket's folder.
	if err := os.Chmod(p.socket, 0o660); err != nil {
		listener.Close()
		return fmt.Errorf("socket: %w", err)
	}

	var work sync.WaitGroup
	work.Go(func() {
		sched.Run(ctx, logger, time.Minute, jobs(logger, live, db, backups, alerts, desk, registration, adminRoutes.ReadDirectory, telling, auditing, p.free)...)
	})
	work.Go(func() { follow(ctx, logger, telling.Follow) })
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	logger.Info("serving", slog.String("version", build), slog.String("socket", p.socket))

	// A listener failure shuts down the run as a signal does.
	var failed error
	select {
	case err := <-served:
		failed = fmt.Errorf("serve: %w", err)
		restart()
	case <-ctx.Done():
	}
	// Stop accepting, let the requests in flight finish, and only then let
	// the deferred Close checkpoint the write-ahead log.
	logger.Info("shutting down")
	patience, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := server.Shutdown(patience); err != nil {
		// Cut off the rest, so that nothing reads a closed database.
		logger.Warn("requests were still in progress at shutdown", slog.String("error", err.Error()))
		server.Close()
	}
	work.Wait()
	return failed
}

// lockFile is locked by the running service for its whole life.
const lockFile = "visitor.lock"

// exclusive takes the service's lock, retrying every poll while another
// process holds it and touching nothing else meanwhile. It returns the
// locked file (closing releases it), or nil when ctx ends first. The kernel
// releases the lock however the process ends.
func exclusive(ctx context.Context, logger *slog.Logger, root *os.Root, poll time.Duration) (*os.File, error) {
	file, err := root.OpenFile(lockFile, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock: %w", err)
	}
	waited := false
	for {
		err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			if waited {
				logger.Info("the other instance of the service ended, and this one starts")
			}
			return file, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			file.Close()
			return nil, fmt.Errorf("lock: %w", err)
		}
		if !waited {
			logger.Warn("another instance of the service is running on the data directory, and this one waits until it ends")
			waited = true
		}
		select {
		case <-ctx.Done():
			file.Close()
			return nil, nil
		case <-time.After(poll):
		}
	}
}

// follow runs the notifications' delivery loop until ctx is done, starting
// a new loop after a panic.
func follow(ctx context.Context, logger *slog.Logger, deliver func(context.Context)) {
	for ctx.Err() == nil {
		if err := sched.Guard(func() error { deliver(ctx); return nil }); err != nil {
			logger.ErrorContext(ctx, "sending notifications failed", slog.String("error", err.Error()))
		}
	}
}

// freeSpace returns how many bytes a user other than root can still write to
// the file system that holds the folder.
func freeSpace(folder string) (uint64, error) {
	var disk syscall.Statfs_t
	if err := syscall.Statfs(folder, &disk); err != nil {
		return 0, fmt.Errorf("free disk space: %w", err)
	}
	return disk.Bavail * uint64(disk.Frsize), nil
}

// jobs returns the scheduler's jobs. Each is idempotent, so all run at
// startup and at every tick.
func jobs(logger *slog.Logger, live *settings.Live, db *store.Store, backups *backup.Service, alerts *web.Alerts, desk *system.Desk,
	registration *m365.Service, readDirectory func(context.Context) (admin.Directory, error), telling *notify.Service, auditing *audit.Service,
	free func() (uint64, error)) []sched.Job {
	var verified bool       // whether the record was verified since the start
	var logged time.Time    // when the chain head was last logged
	var directory time.Time // when the directories are read next
	return []sched.Job{
		// Once after each start, beside the requests: it reads every visit,
		// so a start that waited for it would take longer each year. It is
		// the first job, so that the last one, which reports the alerts,
		// never finds this one missing and reports it as cleared.
		{Name: "verify the visit log", Run: func(ctx context.Context, _ time.Time) error {
			if verified {
				return nil
			}
			report, err := db.Verify(ctx, nil)
			if err != nil {
				return err
			}
			verified = true
			if report.OK() {
				logger.InfoContext(ctx, "the visit log was verified", slog.Int64("events", report.Events), slog.String("head", report.Head.Hash))
				return nil
			}
			// Only raised here: a Verify requested meanwhile may have found
			// more, and nothing is raised before the start.
			alerts.Set(web.ChainBroken, true)
			logger.ErrorContext(ctx, "the visit log failed verification at startup",
				slog.Int("problems", report.Total), slog.Any("first", report.Problems))
			return nil
		}},
		{Name: "close the visits still open at midnight", Run: func(ctx context.Context, now time.Time) error {
			var errs []error
			for _, site := range live.Get().Sites {
				closed, err := db.AutoClose(ctx, site.Code, site.Midnight(now), now)
				if closed > 0 {
					logger.InfoContext(ctx, "visits closed at midnight", slog.String("site", site.Code), slog.Int("visits", closed))
				}
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		}},
		{Name: "remove the expected guests whose date has passed", Run: func(ctx context.Context, now time.Time) error {
			var errs []error
			for _, site := range live.Get().Sites {
				removed, err := db.ExpireExpected(ctx, site.Code, site.Day(now))
				if removed > 0 {
					logger.InfoContext(ctx, "expected guests removed after their date", slog.String("site", site.Code), slog.Int("guests", removed))
				}
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		}},
		{Name: "purge the details past the retention period", Run: func(ctx context.Context, now time.Time) error {
			retention := live.Get().Retention
			if retention == 0 {
				return nil
			}
			purged, err := db.Purge(ctx, now.Add(-retention), now)
			if purged > 0 {
				logger.InfoContext(ctx, "visitor details purged", slog.Int("visits", purged))
			}
			return err
		}},
		{Name: "remove expired sessions", Run: func(ctx context.Context, now time.Time) error {
			return db.ExpireSessions(ctx, now)
		}},
		{Name: "check whether an Administrator still has a temporary password", Run: func(ctx context.Context, _ time.Time) error {
			given, err := db.GivenPasswords(ctx)
			if err == nil {
				alerts.Set(web.DefaultPassword, given)
			}
			return err
		}},
		{Name: "check whether the Microsoft 365 certificate is about to expire", Run: func(context.Context, time.Time) error {
			alerts.Set(web.M365CertificateExpiring, registration.Expiring())
			return nil
		}},
		{Name: "check whether the syslog client certificate is about to expire", Run: func(context.Context, time.Time) error {
			alerts.Set(web.SyslogCertificateExpiring, auditing.Expiring())
			return nil
		}},
		{Name: "read the outcome of the last update run", Run: func(context.Context, time.Time) error {
			// An unreadable outcome counts as a failed update.
			outcome, err := desk.Outcome()
			alerts.Set(web.UpdateFailed, err != nil || outcome.Failed)
			return err
		}},
		{Name: "read the system service's report on the web server", Run: func(_ context.Context, now time.Time) error {
			status := desk.Status()
			report := status.Web
			alerts.Set(web.ACMEFailed, status.ACME.Failed(now))
			alerts.Set(web.CertificateExpiring, report.Expiring)
			alerts.Set(web.TLSFailed, report.Verified != nil && report.Verified.Problem != "")
			return desk.Settle()
		}},
		{Name: "remove safety copies older than seven days", Run: func(_ context.Context, now time.Time) error {
			return db.ExpireSafetyCopies(now)
		}},
		// The builds of an update run take up to 2 GB for some minutes, so the
		// alert stays as it is until the run has ended. A service that starts
		// during one raises it only then: the build is still on the disk.
		{Name: "check the free disk space", Run: func(_ context.Context, now time.Time) error {
			if run := desk.Progress(desk.Look(), now); run.Busy && !run.Starting {
				return nil
			}
			left, err := free()
			// A measurement that failed says nothing about the disk.
			if err == nil {
				alerts.Set(web.DiskLow, left < web.LeastSpace)
			}
			return err
		}},
		// The chain head is logged at startup and daily: a head recorded
		// where the service cannot rewrite it reveals a rewritten or
		// truncated chain.
		{Name: "log the chain head", Run: func(ctx context.Context, now time.Time) error {
			if now.Sub(logged) < 24*time.Hour {
				return nil
			}
			head, err := db.Head(ctx)
			if err != nil {
				return err
			}
			logger.InfoContext(ctx, "chain head", slog.Int64("event", head.Seq), slog.String("hash", head.Hash))
			logged = now
			return nil
		}},
		{Name: "check whether the syslog collector is unreachable", Run: auditing.Watch},
		// The jobs from here on call other servers and can stall, so they
		// run after the local jobs. SharePoint comes first, so that the close
		// and purge jobs' changes reach it within the same minute.
		{Name: "write the visits to the SharePoint visitor log", Run: auditing.Follow},
		// Once a day, or an hour after a failed read, so a directory that is
		// down is not queried every minute.
		{Name: "sync the directories", Run: func(ctx context.Context, now time.Time) error {
			if now.Before(directory) {
				return nil
			}
			directory = now.Add(24 * time.Hour)
			found, err := readDirectory(ctx)
			// An Administrator's sync in progress counts as this one.
			if errors.Is(err, admin.ErrSyncInProgress) {
				return nil
			}
			// Linked or unlinked accounts lose sessions; only the log tells.
			if found.Joined > 0 || found.Unlinked > 0 {
				logger.InfoContext(ctx, "directory sync", slog.Int("joined_users", found.Joined), slog.Int("unlinked_users", found.Unlinked))
			}
			if err != nil {
				directory = now.Add(time.Hour)
			}
			return err
		}},
		// The alert follows the last backup, scheduled or manual. A backup
		// due while another runs counts as that one.
		{Name: "back up the database when it is due", Run: func(ctx context.Context, now time.Time) error {
			var err error
			if backups.Due(now) {
				if err = backups.Run(ctx, now); errors.Is(err, backup.ErrRunning) {
					err = nil
				}
			}
			alerts.Set(web.BackupFailed, backups.Failed())
			return err
		}},
		// Last, so that it sees the alerts as the earlier jobs left them.
		{Name: "send the notifications that are due", Run: telling.Deliver},
	}
}

// resetFile, created in the data directory by an operator with root, makes
// the next startup reset the first account to its fresh-install state.
const resetFile = "reset-admin"

// firstUser makes sure that someone can sign in: a database with no user
// gets the first account with the default password, which the first sign-in
// must change. It also handles resetFile.
func firstUser(ctx context.Context, logger *slog.Logger, root *os.Root, db *store.Store, passwords auth.Passwords) error {
	_, err := root.Lstat(resetFile)
	reset := err == nil
	some, err := db.HasUsers(ctx)
	if err != nil || !reset && some {
		return err
	}
	// Hashing is slow by design, so only this path pays for it.
	password, err := passwords.Hash(auth.DefaultPassword)
	if err != nil {
		return err
	}
	now := time.Now()
	if reset {
		if err := db.ResetFirstUser(ctx, auth.DefaultUser, password, now); err != nil {
			return fmt.Errorf("reset the first account: %w", err)
		}
		if err := root.Remove(resetFile); err != nil {
			return fmt.Errorf("reset the first account: %w", err)
		}
		logger.Warn("the first account was reset to its default password, as the recovery file requested",
			slog.String("account", auth.DefaultUser), slog.String("file", resetFile))
		return nil
	}
	made, err := db.EnsureFirstUser(ctx, auth.DefaultUser, password, now)
	if made {
		logger.Warn("the database had no user: the first account was created with the default password",
			slog.String("account", auth.DefaultUser))
	}
	return err
}
