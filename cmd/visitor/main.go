// Command visitor is the visitor check-in kiosk: one binary that serves the
// kiosk page, the admin pages and the API, and owns the SQLite database.
//
// This package only wires the parts together. The design is described in
// docs/DESIGN.md.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	// Alpine installs no time zone database, and a static binary that cannot
	// load a site's time zone cannot compute its midnight, so the binary
	// embeds its own database.
	_ "time/tzdata"

	"github.com/agentoranger/belvedere/internal/acme"
	"github.com/agentoranger/belvedere/internal/admin"
	"github.com/agentoranger/belvedere/internal/apply"
	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/kiosk"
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

// version and commit are the release tag and the commit it was built from,
// set by the build with -ldflags. Together they form the build version: the
// health route reports it, the static files are served under it, and a kiosk
// page rendered by a different build reloads itself.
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
	case name == "acme":
		if err := acme.Run(context.Background()); err != nil {
			fmt.Fprintln(os.Stderr, "visitor acme:", err)
			os.Exit(1)
		}
	default:
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		// After the first signal, a second one ends the process immediately,
		// and so does any signal once the run has returned.
		context.AfterFunc(ctx, stop)
		err := service(ctx, stop, os.Stdout, os.Getenv, build, wiring{
			socket:  system.Socket,
			data:    apply.Production.Data,
			answers: apply.Production.Answers,
			open:    store.Open,
		})
		if err != nil {
			os.Exit(1)
		}
	}
}

// command returns the command that the words after the program's name
// start, the service being "", and false for a line that is refused. The
// root job ("system", internal/apply, which cron starts every minute) is
// the only part of this binary that runs as root. The certificate order
// ("acme", internal/acme) refuses root, because the root job starts it as
// the ACME user, and so does the service, which as root would take over
// the running service's socket and open its database a second time.
func command(words []string, root bool) (string, bool) {
	switch {
	case surplus(words):
		return "", false
	case len(words) == 0:
		return "", !root
	case words[0] == "version", words[0] == "system", words[0] == "acme" && !root:
		return words[0], true
	}
	return "", false
}

// surplus reports whether the words after the program's name are one too
// many. A command takes no further word, so that a mistyped line is not run
// as the command it starts with. The one exception is the second process
// of the root job, which the first starts as "system watch".
func surplus(words []string) bool {
	return len(words) > 1 && !(len(words) == 2 && words[0] == "system" && words[1] == "watch")
}

// service runs the service as main starts it, until ctx is done. Every log
// line goes to out and to the forwarder that sends it to a collector, from
// the first line at startup to the last line at shutdown, which names the
// reason when the run failed. stopped is called as soon as the run returns,
// before the last lines are sent.
func service(ctx context.Context, stopped func(), out io.Writer, getenv func(string) string, build string, p wiring) error {
	p.forward = audit.NewForwarder(strings.ToLower(brand.Name), time.Now)
	logger := slog.New(slog.NewJSONHandler(io.MultiWriter(out, p.forward), nil))
	sending, sent := context.WithCancel(context.Background())
	left := make(chan struct{})
	go func() {
		p.forward.Run(sending)
		close(left)
	}()
	err := run(ctx, logger, getenv, build, p)
	stopped()
	if err != nil {
		logger.Error("the service stopped", slog.String("error", err.Error()))
	}
	sent()
	<-left
	return err
}

// usage prints the forms of the command line and ends the process.
func usage() {
	fmt.Fprintln(os.Stderr, "usage: visitor            the service, as its own user and never as root")
	fmt.Fprintln(os.Stderr, "       visitor version    the build")
	fmt.Fprintln(os.Stderr, "       visitor system     the root job, which cron starts each minute")
	fmt.Fprintln(os.Stderr, "       visitor acme       a certificate order, which the root job starts as visitor-acme")
	os.Exit(2)
}

// wiring is what differs between the service in production and a test of
// it. Production has fixed file locations, the full work factor, the
// SQLite driver and the forwarder that service feeds from the first log
// line; a test has a temporary folder, less work, a driver that fails the
// statements it chooses, and a forwarder of its own.
type wiring struct {
	socket  string // the Unix socket Caddy connects to
	data    string // the data directory, which contains the database
	answers string // the folder of root's responses and the update run's result
	// passwords hashes the local accounts' passwords. The zero value uses
	// the full work factor.
	passwords auth.Passwords
	// open opens the database: store.Open.
	open func(ctx context.Context, path string) (*store.Store, error)
	// forward also receives the log and forwards it to a collector.
	forward *audit.Forwarder
}

// run is the whole service. It returns when ctx is done and everything has
// shut down, or immediately with the reason the service cannot start.
func run(ctx context.Context, logger *slog.Logger, getenv func(string) string, build string, p wiring) error {
	// All file access goes through the data directory.
	root, err := os.OpenRoot(p.data)
	if err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	defer root.Close()

	// Only one service runs on a data directory. A second one would open the
	// database beside the first and take the socket from it, and both would
	// run the scheduler's jobs. So nothing below happens before this run
	// holds the lock, which it keeps until it ends.
	held, err := exclusive(ctx, logger, root, time.Second)
	if err != nil || held == nil {
		return err
	}
	defer held.Close()

	// Startup is the only code that opens the database, and the only code
	// that replaces it: a restore or a reset that an Administrator staged is
	// put in place first. The log line names the Administrator and both
	// chain heads, and the Administrator who did it cannot remove either that
	// line or the event in the new chain. A staged database that cannot be
	// applied is discarded, and the lobby continues with its current
	// database.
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

	// The migrations run inside Open, then the record is verified, and only
	// then is anything served. A record that fails verification raises the
	// alert but never stops the service: the lobby keeps working and new
	// events are still appended.
	db, err := p.open(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(); err != nil {
			logger.Error("closing the database", slog.String("error", err.Error()))
		}
	}()
	if err := db.TuningFault(); err != nil {
		logger.Error("the stored database tuning could not be loaded, and the defaults are in use", slog.String("error", err.Error()))
	}
	// A record created before the chain included the NDA texts gets events
	// for them now.
	if texts, err := db.RecordNDAs(ctx, time.Now()); err != nil {
		logger.Error("the published NDA texts were not added to the chain", slog.String("error", err.Error()))
	} else if texts > 0 {
		logger.Info("the published NDA texts were added to the chain", slog.Int("texts", texts))
	}
	alerts := &web.Alerts{}
	report, err := db.Verify(ctx, nil)
	if err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	alerts.Set(web.ChainBroken, !report.OK())
	if !report.OK() {
		logger.Error("the visit log failed verification at startup",
			slog.Int("problems", report.Total), slog.Any("first", report.Problems))
	}

	// The uploaded logo and background, which the settings name.
	library, err := media.Open(root)
	if err != nil {
		return err
	}
	if err := library.Fault(); err != nil {
		logger.Error("a stored logo or background was not loaded", slog.String("error", err.Error()))
	}
	// The settings saved by an Administrator on the staff pages. If an
	// installation has a settings file, it fills in any setting not set yet.
	live, err := settings.Load(ctx, db, build, library)
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	if err := live.Fault(); err != nil {
		logger.Error("a site's stored time zone could not be loaded, and the site's day follows UTC until a time zone is entered again", slog.String("error", err.Error()))
	}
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

	// The single Microsoft 365 app registration, used to reach Entra ID. A
	// registration that cannot be read counts as none, and does not prevent
	// startup.
	registration, err := m365.Open(m365.Options{Root: root})
	if err != nil {
		return err
	}
	if err := registration.Fault(); err != nil {
		logger.Error("the stored Microsoft 365 registration could not be loaded", slog.String("error", err.Error()))
	}

	// The sign-in sources an Administrator configured. Incomplete settings
	// turn both off without preventing startup; local accounts can still
	// sign in.
	sources, err := auth.New(auth.Options{Root: root, M365: registration, Redirect: func() string { return live.Get().Callback() }})
	if err != nil {
		return err
	}
	if err := sources.Fault(); err != nil {
		logger.Error("the stored sign-in source settings could not be loaded, and both sources are off", slog.String("error", err.Error()))
	}

	// Email delivery, with the organization's name, accent color and logo as
	// the Settings and Appearance pages have them at sending time.
	// Incomplete settings turn email off without preventing startup, and
	// the alert for email stays raised until the Notifications page is saved.
	mail, err := email.Open(email.Options{Root: root, M365: registration, Templates: frontend.Templates, Look: func() email.Look {
		now := live.Get()
		return email.Look{Organization: now.Organization, Accent: now.Theme.Light.Accent, Logo: library.Read(media.Logo, email.MaxLogo)}
	}})
	if err != nil {
		return err
	}
	if err := mail.Fault(); err != nil {
		logger.Error("the stored email settings could not be loaded, and email is off", slog.String("error", err.Error()))
	}

	// The log forwarding destination, which receives this installation's
	// host name with each line, and the destination for visits. Incomplete
	// settings forward and write nothing, and do not prevent startup.
	p.forward.Named(func() string {
		if address := live.Get().Address; address != nil {
			return address.Hostname()
		}
		name, _ := os.Hostname()
		return name
	})
	auditing, err := audit.Open(audit.Options{Root: root, Forward: p.forward, Store: db, M365: registration, Logger: logger,
		Alert: func(failing bool) { alerts.Set(web.SharePointFailed, failing) },
		Away:  func(failing bool) { alerts.Set(web.SyslogFailed, failing) }})
	if err != nil {
		return err
	}
	// The alert of each destination that the settings had turned on stays
	// raised until the Auditing page is saved.
	if err := auditing.Fault(); err != nil {
		logger.Error("the stored auditing settings could not be loaded: the log is not forwarded and no visit is written to SharePoint", slog.String("error", err.Error()))
	}
	// Visits that came with a restore or a reset are not written to
	// SharePoint.
	if replaced != nil {
		if err := auditing.Skip(ctx); err != nil {
			return err
		}
	}

	// The backup time of day is read in the time zone of the first site, as
	// the settings define it at that moment.
	backups, err := backup.New(backup.Options{Root: root, Snapshot: db.Snapshot, Zone: func() *time.Location { return live.Get().Zone() }})
	if err != nil {
		return err
	}
	alerts.Set(web.BackupFailed, backups.Failed())

	// An Administrator's requests to the container go through a folder in
	// the data directory, and root's responses come back in the same folder
	// as the update run's results.
	desk, err := system.Open(root, p.answers)
	if err != nil {
		return err
	}

	// A restore or a reset ends this run: the supervisor restarts the
	// service, and the new startup puts the new database in place.
	ctx, restart := context.WithCancel(ctx)
	defer restart()

	// Notifications about guests and alerts. An alert's text comes from the
	// staff pages, which are created after this.
	var adminRoutes *admin.Handler
	telling, err := notify.New(notify.Options{Store: db, Mail: mail, M365: registration, Settings: live, Alerts: alerts, Logger: logger, Now: time.Now,
		Words: func(code string) string { return adminRoutes.AlertSays(code) }})
	if err != nil {
		return err
	}
	// Nobody is notified about what came with a restore or a reset.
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
		Told:      telling.Wake,
		Teams:     telling.TeamsOn,
		Missed:    telling.Missed,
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
	mux.Handle(web.HealthPattern, web.Health{Version: build, Alerts: alerts, Writable: db.Writable, NDA: db.CurrentNDAID,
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
	// Only the service and Caddy can access the socket's folder; both can
	// read and write the socket itself.
	if err := os.Chmod(p.socket, 0o660); err != nil {
		listener.Close()
		return fmt.Errorf("socket: %w", err)
	}

	var work sync.WaitGroup
	work.Go(func() {
		sched.Run(ctx, logger, time.Minute, jobs(logger, live, db, backups, alerts, desk, registration, adminRoutes.ReadDirectory, telling, auditing)...)
	})
	work.Go(func() { follow(ctx, logger, telling.Follow) })
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	logger.Info("serving", slog.String("version", build), slog.String("socket", p.socket),
		slog.Int64("events", report.Events), slog.String("head", report.Head.Hash))

	// A listener failure shuts down the run in the same orderly way as a
	// signal.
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
		// Requests still in flight after the timeout are cut off, so that
		// nothing reads a closed database.
		logger.Warn("requests were still in progress at shutdown", slog.String("error", err.Error()))
		server.Close()
	}
	work.Wait()
	return failed
}

// lockFile is the file in the data directory that a running service holds
// a lock on for its whole life.
const lockFile = "visitor.lock"

// exclusive takes the service's lock. While another process holds it, this
// one waits and tries again every poll, so that it starts the moment the
// other one ends, and it touches nothing else meanwhile. It returns the
// file that holds the lock, which closing releases, or nil when ctx ends
// first. The kernel releases the lock of a process that ends in any way.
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

// follow runs the notifications' delivery loop until ctx is done. A panic
// ends one delivery loop, and the next wake-up starts another.
func follow(ctx context.Context, logger *slog.Logger, deliver func(context.Context)) {
	for ctx.Err() == nil {
		if err := sched.Guard(func() error { deliver(ctx); return nil }); err != nil {
			logger.ErrorContext(ctx, "sending notifications failed", slog.String("error", err.Error()))
		}
	}
}

// jobs returns every job the scheduler runs. Each job brings its state up to
// date and is idempotent, so all of them run at startup and at every tick.
func jobs(logger *slog.Logger, live *settings.Live, db *store.Store, backups *backup.Service, alerts *web.Alerts, desk *system.Desk,
	registration *m365.Service, readDirectory func(context.Context) (admin.Directory, error), telling *notify.Service, auditing *audit.Service) []sched.Job {
	var logged time.Time    // when the chain head was last logged
	var directory time.Time // when the directories are read next
	return []sched.Job{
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
			// Nothing is purged until an Administrator sets a retention
			// period.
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
		{Name: "read the outcome of the last update run", Run: func(context.Context, time.Time) error {
			// An outcome that cannot be read means the update was not
			// healthy.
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
			return nil
		}},
		{Name: "remove safety copies older than seven days", Run: func(_ context.Context, now time.Time) error {
			return db.ExpireSafetyCopies(now)
		}},
		// The chain head is logged at startup and once a day. A head recorded
		// where the service cannot rewrite it later reveals a chain that was
		// rewritten or truncated.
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
		// The jobs from here on call another server and can take as long as
		// it does not respond, so they run after the local jobs. SharePoint
		// comes first among them, so that the changes of the close and purge
		// jobs reach it within the same minute.
		{Name: "write the visits to the SharePoint visitor log", Run: auditing.Follow},
		// Once a day, or an hour after a failed read, so a directory that is
		// down is not queried every minute.
		{Name: "sync the directories", Run: func(ctx context.Context, now time.Time) error {
			if now.Before(directory) {
				return nil
			}
			directory = now.Add(24 * time.Hour)
			found, err := readDirectory(ctx)
			// A sync that is due while an Administrator's sync runs counts as
			// that sync, which reads the same groups.
			if errors.Is(err, admin.ErrSyncInProgress) {
				return nil
			}
			// Accounts that a sync links or unlinks lose sessions, and
			// nobody is at a page to be told of it.
			if found.Joined > 0 || found.Unlinked > 0 {
				logger.InfoContext(ctx, "directory sync", slog.Int("joined_users", found.Joined), slog.Int("unlinked_users", found.Unlinked))
			}
			if err != nil {
				directory = now.Add(time.Hour)
			}
			return err
		}},
		// The alert follows the last backup, scheduled or manual: a failure
		// raises it and the next success clears it. A backup that is due
		// while another is running counts as that running backup.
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

// resetFile is the file that an operator with root access to the container
// creates in the data directory to regain access: the next startup resets
// the first account to its state on a fresh install.
const resetFile = "reset-admin"

// firstUser makes sure that someone can sign in. A database with no user
// gets the first account, with the default password that the first sign-in
// must change. It also handles the operator's reset file.
func firstUser(ctx context.Context, logger *slog.Logger, root *os.Root, db *store.Store, passwords auth.Passwords) error {
	_, err := root.Lstat(resetFile)
	reset := err == nil
	some, err := db.HasUsers(ctx)
	if err != nil || !reset && some {
		return err
	}
	// The password is hashed only at this point, because hashing is slow by
	// design: a startup that finds existing users skips the cost.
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
