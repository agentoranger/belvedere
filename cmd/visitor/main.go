// Command visitor is the visitor check-in kiosk: one binary that serves the
// kiosk page, the admin pages and the API, and owns the SQLite database.
//
// This package only wires the parts together. The design is docs/DESIGN.md.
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
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
	// Alpine installs no time zone database, and a static binary that cannot
	// load a site's zone cannot find its midnight: the binary carries its own.
	_ "time/tzdata"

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

// The release tag and the commit it was built from, set by the build with
// -ldflags. Together they are the build's version: the health route reports
// it, the static files are served under it, and a kiosk page that another
// build rendered loads itself anew.
var (
	version = "dev"
	commit  = "none"
)

func main() {
	build := version + "-" + commit
	if len(os.Args) > 1 && os.Args[1] == "version" {
		fmt.Println(build)
		return
	}
	// Root's own run, which cron starts each minute and which then watches
	// that minute through: it applies what an Administrator asked for about
	// the web server and the update run, within a second or two, and is the
	// only part of this binary that ever runs as root.
	if len(os.Args) > 1 && os.Args[1] == "system" {
		// Cron gives its jobs a short path, and the web server and the service
		// manager are not on it.
		os.Setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
		// What cron starts hands the minute to a process of its own and returns.
		// Cron starts no job whose last start it has not seen end, and a start
		// that stayed for its minute was seen to end too late: the run began
		// every other minute.
		if len(os.Args) == 2 {
			if err := apply.System.Start(os.Args[0], "system", "watch"); err != nil {
				fmt.Fprintln(os.Stderr, "visitor system:", err)
				os.Exit(1)
			}
			return
		}
		// The time is this run's own as well as its programs': a run that hangs
		// would keep the update run's lock, and nothing would ever update again.
		time.AfterFunc(apply.Limit, func() {
			fmt.Fprintln(os.Stderr, "visitor system: gave up after", apply.Limit)
			os.Exit(1)
		})
		err := apply.Watch(context.Background(), apply.Production, apply.System, apply.Span, apply.Tick, apply.Patience)
		if err != nil {
			fmt.Fprintln(os.Stderr, "visitor system:", err)
			os.Exit(1)
		}
		return
	}
	// Anything else is a mistake, and so is root: either would take the
	// running service's socket and open its database a second time.
	if len(os.Args) > 1 || os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "usage: visitor            the service, as its own user and never as root")
		fmt.Fprintln(os.Stderr, "       visitor version    the build")
		fmt.Fprintln(os.Stderr, "       visitor system     root's run, which cron starts each minute")
		os.Exit(2)
	}
	// Every line of the log goes to the file and to whatever forwards it to
	// a collector, which sends from the first line of the start to the last
	// of the stop.
	forward := audit.NewForwarder(strings.ToLower(brand.Name), time.Now)
	logger := slog.New(slog.NewJSONHandler(io.MultiWriter(os.Stdout, forward), nil))
	sending, sent := context.WithCancel(context.Background())
	left := make(chan struct{})
	go func() {
		forward.Run(sending)
		close(left)
	}()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	// From the first signal on, a second one ends the process at once.
	context.AfterFunc(ctx, stop)
	err := run(ctx, logger, os.Getenv, build, paths{
		socket:  system.Socket,
		data:    apply.Production.Data,
		answers: apply.Production.Answers,
		forward: forward,
	})
	stop()
	if err != nil {
		logger.Error("the service stopped", slog.String("error", err.Error()))
	}
	sent()
	<-left
	if err != nil {
		os.Exit(1)
	}
}

// paths are where the service lives. They are fixed in production; the
// tests put them in a temporary folder.
type paths struct {
	socket  string // the Unix socket Caddy reaches the service on
	data    string // the data directory, which holds the database
	answers string // the folder of root's answers and the update run's outcome
	// passwords hashes the local accounts' passwords. The zero value does
	// the full work; the tests do less.
	passwords auth.Passwords
	// forward is what the log is also written to, which forwards it. A run
	// without one forwards nothing.
	forward *audit.Forwarder
}

// run is the whole service. It returns when ctx is done and everything has
// shut down, or at once with the reason the service cannot start.
func run(ctx context.Context, logger *slog.Logger, getenv func(string) string, build string, p paths) error {
	templates, err := fs.Sub(frontend.Files, "templates")
	if err != nil {
		return err
	}
	static, err := fs.Sub(frontend.Files, "static")
	if err != nil {
		return err
	}

	// Every file the service touches is reached through the data directory.
	root, err := os.OpenRoot(p.data)
	if err != nil {
		return fmt.Errorf("data directory: %w", err)
	}
	defer root.Close()

	// Startup is the only code that opens the database, and the only code
	// that swaps it: a restore or a reset that an admin staged is put in
	// place first. The log line names the admin and both chain heads, and
	// neither that line nor the event in the new chain can be removed by the
	// admin who did it. A staged database that cannot be applied is dropped,
	// and the lobby goes on with the database it had.
	path := filepath.Join(p.data, "visitor.db")
	replaced, err := store.ApplyPending(ctx, path, time.Now())
	if err != nil {
		logger.Error("a staged restore or reset was not applied", slog.String("error", err.Error()))
	}
	if replaced != nil {
		logger.Warn("the database was replaced", slog.String("by", string(replaced.Kind)), slog.String("admin", replaced.By),
			slog.Int64("replaced_event", replaced.Replaced.Seq), slog.String("replaced_head", replaced.Replaced.Hash),
			slog.Int64("event", replaced.Head.Seq), slog.String("head", replaced.Head.Hash))
		if replaced.Unread != nil {
			logger.Error("the replaced database could not be read: its head is not named, or its kiosks enroll again",
				slog.String("error", replaced.Unread.Error()))
		}
	}

	// The migrations run inside Open, then the record is verified, and only
	// then is anything served. A record that fails its check raises the alert
	// and never stops the service: the lobby keeps working and new events
	// keep appending.
	db, err := store.Open(ctx, path)
	if err != nil {
		return err
	}
	defer func() {
		if err := db.Close(); err != nil {
			logger.Error("closing the database", slog.String("error", err.Error()))
		}
	}()
	// A record from before the chain held the NDA texts gets their events.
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
		logger.Error("the record failed its check at startup",
			slog.Int("problems", report.Total), slog.Any("first", report.Problems))
	}

	// What an Administrator set on the staff pages. Where an installation has
	// a settings file, it fills whatever is not set yet.
	live, err := settings.Load(ctx, db, build)
	if err != nil {
		return fmt.Errorf("settings: %w", err)
	}
	library, err := media.Open(root)
	if err != nil {
		return err
	}
	if err := live.UseMedia(ctx, library); err != nil {
		return err
	}
	took, wrong := live.Seed(ctx, getenv)
	if len(took) > 0 {
		logger.Info("settings taken from the settings file", slog.Any("taken", took))
	}
	for _, err := range wrong {
		logger.Error("a value of the settings file was not taken", slog.String("error", err.Error()))
	}

	if err := firstUser(ctx, logger, root, db, p.passwords); err != nil {
		return err
	}

	// The one registration with Microsoft 365, which Entra ID is reached
	// through. One that cannot be read is no registration, and stops nothing.
	registration, err := m365.Open(m365.Options{Root: root})
	if err != nil {
		return err
	}
	if err := registration.Fault(); err != nil {
		logger.Error("the stored registration with Microsoft 365 was not taken", slog.String("error", err.Error()))
	}

	// The sign-in sources an Administrator set up. Settings that are not
	// whole leave both off and stop nothing: the local accounts sign in.
	sources, err := auth.New(auth.Options{Root: root, M365: registration, Redirect: func() string { return live.Get().Callback() }})
	if err != nil {
		return err
	}
	if err := sources.Fault(); err != nil {
		logger.Error("the stored sign-in sources were not taken, and both are off", slog.String("error", err.Error()))
	}

	// How a message leaves, and in whose name and colors: the organization's,
	// as the Settings and the Appearance pages have them at that moment.
	// Settings that are not whole leave email off and stop nothing.
	mail, err := email.Open(email.Options{Root: root, M365: registration, Templates: templates, Look: func() email.Look {
		now := live.Get()
		return email.Look{Organization: now.Organization, Accent: now.Theme.Light.Accent, Logo: library.Read(media.Logo, email.MaxLogo)}
	}})
	if err != nil {
		return err
	}
	if err := mail.Fault(); err != nil {
		logger.Error("the stored email settings were not taken, and email is off", slog.String("error", err.Error()))
	}

	// Where the log is forwarded to, which carries the name this
	// installation is reached by, and where the visits are written to.
	// Settings that are not whole forward nothing, write nothing and stop
	// nothing.
	if p.forward == nil {
		p.forward = audit.NewForwarder(strings.ToLower(brand.Name), time.Now)
	}
	p.forward.Named(func() string {
		if address := live.Get().Address; address != nil {
			return address.Hostname()
		}
		name, _ := os.Hostname()
		return name
	})
	auditing, err := audit.Open(audit.Options{Root: root, Forward: p.forward, Store: db, M365: registration, Logger: logger,
		Alert: func(failing bool) { alerts.Set(web.SharePointFailed, failing) }})
	if err != nil {
		return err
	}
	if err := auditing.Fault(); err != nil {
		logger.Error("the stored auditing settings were not taken: the log is forwarded nowhere and no visit is written to SharePoint", slog.String("error", err.Error()))
	}
	// The visits a restore or a reset brought are not written to SharePoint.
	if replaced != nil {
		if err := auditing.Skip(ctx); err != nil {
			return err
		}
	}

	// The schedule's time of day is read on the clock of the first site, as
	// the settings name it at that moment.
	backups, err := backup.New(backup.Options{Root: root, Snapshot: db.Snapshot, Zone: func() *time.Location { return live.Get().Zone() }})
	if err != nil {
		return err
	}
	alerts.Set(web.BackupFailed, backups.Failed())

	// What an Administrator asks of the container goes through a folder of
	// the data directory, and root's answers come back beside the update
	// run's own.
	desk, err := system.Open(root, p.answers)
	if err != nil {
		return err
	}

	// A restore or a reset ends this run: the supervisor starts the service
	// again, and that start puts the new database in place.
	ctx, restart := context.WithCancel(ctx)
	defer restart()

	// Who is told of a guest, and of the alerts. The words of an alert are
	// the staff pages' own, which are made after this.
	var adminRoutes *admin.Handler
	telling, err := notify.New(notify.Options{Store: db, Mail: mail, M365: registration, Settings: live, Alerts: alerts, Logger: logger, Now: time.Now,
		Words: func(code string) string { return adminRoutes.AlertSays(code) }})
	if err != nil {
		return err
	}
	// What a restore or a reset brought is told to nobody.
	if replaced != nil {
		if err := telling.Skip(ctx); err != nil {
			return err
		}
	}

	kioskRoutes, err := kiosk.New(kiosk.Options{
		Store:     db,
		Notifier:  telling,
		Settings:  live,
		Now:       time.Now,
		Version:   build,
		Templates: templates,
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
		Templates: templates,
		Icon:      frontend.Icon,
	})
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	kioskRoutes.Register(mux)
	adminRoutes.Register(mux)
	mux.Handle(web.StaticPattern, web.Static(build, static))
	mux.Handle(web.LookPattern, web.Styles(static, func() (string, string) { now := live.Get(); return now.Look, now.CSS() }))
	mux.Handle(media.Pattern, library)
	mux.Handle(web.HealthPattern, web.Health{Version: build, Alerts: alerts, Writable: db.Writable, NDA: db.CurrentNDAID,
		Look: func() string { return live.Get().Look }})
	server := &http.Server{
		Handler: web.Stack(logger, map[string]int64{
			admin.RestorePath: admin.MaxUpload, admin.CertificatePath: admin.MaxCertificate, admin.MediaPath: admin.MaxMedia, admin.BackgroundPath: admin.MaxMedia,
		}, mux),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}

	// The socket of a run that did not end cleanly is in the way of this one.
	if err := os.Remove(p.socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("socket: %w", err)
	}
	listener, err := net.Listen("unix", p.socket)
	if err != nil {
		return fmt.Errorf("socket: %w", err)
	}
	// The socket's folder lets in the service and Caddy and nobody else; the
	// socket itself is theirs to read and write.
	if err := os.Chmod(p.socket, 0o660); err != nil {
		listener.Close()
		return fmt.Errorf("socket: %w", err)
	}

	var work sync.WaitGroup
	work.Go(func() {
		sched.Run(ctx, logger, time.Minute, jobs(logger, live, db, backups, alerts, desk, registration, adminRoutes.ReadDirectory, telling, p.forward, auditing)...)
	})
	work.Go(func() {
		// A panic ends one delivery, and the next wake starts another.
		for ctx.Err() == nil {
			if err := sched.Guard(func() error { telling.Follow(ctx); return nil }); err != nil {
				logger.ErrorContext(ctx, "telling people failed", slog.String("error", err.Error()))
			}
		}
	})
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	logger.Info("serving", slog.String("version", build), slog.String("socket", p.socket),
		slog.Int64("events", report.Events), slog.String("head", report.Head.Hash))

	// A listener that fails ends the run the same orderly way a signal does.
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
		// What is still in flight after that long is cut off, so that
		// nothing reads a database that is closed.
		logger.Warn("requests were still in flight at the stop", slog.String("error", err.Error()))
		server.Close()
	}
	work.Wait()
	return failed
}

// jobs is everything the scheduler runs. Each brings its state up to now and
// is safe to run twice, so all of them run at startup and at every tick.
func jobs(logger *slog.Logger, live *settings.Live, db *store.Store, backups *backup.Service, alerts *web.Alerts, desk *system.Desk,
	registration *m365.Service, readDirectory func(context.Context) (admin.Directory, error), telling *notify.Service, forward *audit.Forwarder, auditing *audit.Service) []sched.Job {
	var logged time.Time    // when the head of the chain last went to the log
	var directory time.Time // when the directories are read next
	var away bool           // whether the log's collector was last found away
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
		{Name: "remove the expected guests whose day has passed", Run: func(ctx context.Context, now time.Time) error {
			var errs []error
			for _, site := range live.Get().Sites {
				removed, err := db.ExpireExpected(ctx, site.Code, site.Day(now))
				if removed > 0 {
					logger.InfoContext(ctx, "expected guests removed after their day", slog.String("site", site.Code), slog.Int("guests", removed))
				}
				errs = append(errs, err)
			}
			return errors.Join(errs...)
		}},
		{Name: "purge the details past the retention period", Run: func(ctx context.Context, now time.Time) error {
			// Nothing is purged until an Administrator has said after how long.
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
		{Name: "remove the sessions that ended", Run: func(ctx context.Context, now time.Time) error {
			return db.ExpireSessions(ctx, now)
		}},
		{Name: "say whether an Administrator still has a password it was given", Run: func(ctx context.Context, _ time.Time) error {
			given, err := db.GivenPasswords(ctx)
			if err == nil {
				alerts.Set(web.DefaultPassword, given)
			}
			return err
		}},
		{Name: "say whether the certificate for Microsoft 365 is about to end", Run: func(context.Context, time.Time) error {
			alerts.Set(web.M365CertificateExpiring, registration.Expiring())
			return nil
		}},
		{Name: "read the outcome of the last update run", Run: func(context.Context, time.Time) error {
			// One alert code to a line, for the two alerts that run can raise. A
			// status that cannot be read is not a healthy update.
			notes, err := desk.UpdateNotes()
			alerts.Set(web.UpdateFailed, err != nil || slices.Contains(notes, web.UpdateFailed))
			alerts.Set(web.CertificateExpiring, slices.Contains(notes, web.CertificateExpiring))
			return err
		}},
		{Name: "remove the safety copies past their seven days", Run: func(_ context.Context, now time.Time) error {
			return db.ExpireSafetyCopies(now)
		}},
		// The head of the chain goes to the log at startup and once a day: a
		// head recorded where the service cannot rewrite it is what later
		// shows a chain that was rewritten or cut short.
		{Name: "log the head of the chain", Run: func(ctx context.Context, now time.Time) error {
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
		// The file has every line. What the collector missed is said there
		// once, and to the collector itself when it is back.
		{Name: "say whether the collector of the log is away", Run: func(ctx context.Context, _ time.Time) error {
			failing := forward.Failing()
			alerts.Set(web.SyslogFailed, failing)
			switch status := forward.Status(); {
			case failing && !away:
				logger.ErrorContext(ctx, "the collector of the log has taken no line for a while, and lines wait for it",
					slog.String("syslog_error", status.Fault), slog.Int("waiting", status.Waiting), slog.Int64("lost", status.Lost))
			case away && !failing:
				logger.InfoContext(ctx, "the collector of the log takes lines again", slog.Int64("lost", status.Lost))
			}
			away = failing
			return nil
		}},
		// The jobs from here on ask another computer and can take as long as
		// it does not answer: they come after the ones that do not. SharePoint
		// is first of them, so that what the jobs that close and purge did is
		// there within the same minute.
		{Name: "write the visits to the SharePoint visitor log", Run: auditing.Follow},
		// Once a day, and an hour after a read that failed: a directory that
		// is down is not asked every minute.
		{Name: "read the people of the directories", Run: func(ctx context.Context, now time.Time) error {
			if now.Before(directory) {
				return nil
			}
			directory = now.Add(24 * time.Hour)
			_, err := readDirectory(ctx)
			if err != nil {
				directory = now.Add(time.Hour)
			}
			return err
		}},
		// The alert follows the last backup, scheduled or by hand: a failure
		// raises it and the next success clears it. One that is due while
		// another runs is that one.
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
		// Last, so that it sees the alerts as the jobs before it left them.
		{Name: "tell whoever is owed a message", Run: telling.Deliver},
	}
}

// resetFile is the file an operator who is root on the container makes in
// the data directory to get back in: the next start puts the first account
// back as a fresh install has it.
const resetFile = "reset-admin"

// firstUser sees to it that somebody can sign in. A database with no user
// gets the first account, with the default password that its first sign-in
// has to change. This is also where the operator's way back in is taken.
func firstUser(ctx context.Context, logger *slog.Logger, root *os.Root, db *store.Store, passwords auth.Passwords) error {
	_, err := root.Lstat(resetFile)
	reset := err == nil
	users, err := db.Users(ctx)
	if err != nil || !reset && len(users) > 0 {
		return err
	}
	// Only now is a password hashed, which is slow on purpose: a start that
	// finds its users pays nothing.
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
		logger.Warn("the first account was put back to its default password, as the file asked",
			slog.String("account", auth.DefaultUser), slog.String("file", resetFile))
		return nil
	}
	made, err := db.EnsureFirstUser(ctx, auth.DefaultUser, password, now)
	if made {
		logger.Warn("the database had no user: the first account was made, with the default password",
			slog.String("account", auth.DefaultUser))
	}
	return err
}
