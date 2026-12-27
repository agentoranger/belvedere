package web

import (
	"context"
	"log/slog"
	"net/http"
	"slices"
	"sync"
)

// The alert codes. An alert shows as a code in the health route and a banner
// on every admin page; a change to the list is logged, and emailed to the
// alerts address, if set.
const (
	ChainBroken         = "chain_broken"
	UpdateFailed        = "update_failed"
	CertificateExpiring = "certificate_expiring"
	BackupFailed        = "backup_failed"
	DefaultPassword     = "default_password"
	DirectoryFailed     = "directory_failed"
	// The Microsoft 365 app registration's certificate, not the web server's.
	M365CertificateExpiring = "m365_certificate_expiring"
	// No email is sent until the problem is fixed, or the mail server confirms
	// none of those it takes. TeamsFailed is the same for Teams notifications.
	MailFailed  = "mail_failed"
	TeamsFailed = "teams_failed"
	// The mail server refused emails to an address and has accepted none for it
	// since.
	MailRefused = "mail_refused"
	// The syslog collector has been unreachable for five minutes.
	SyslogFailed = "syslog_failed"
	// The certificate presented to the syslog collector expires soon.
	SyslogCertificateExpiring = "syslog_certificate_expiring"
	// No visit is written to the SharePoint visitor log until fixed.
	SharePointFailed = "sharepoint_failed"
	// The web server did not serve its certificate and settings at the
	// system service's last check.
	TLSFailed = "tls_failed"
	// Let's Encrypt renewal has failed for a day, or an issued certificate
	// could not be installed.
	ACMEFailed = "acme_failed"
	// Less than LeastSpace is free on the disk that holds the database.
	DiskLow = "disk_low"
)

// LeastSpace is the free disk space, in bytes, below which DiskLow is raised:
// room for about 65,000 more visits with their seven snapshots.
const LeastSpace = 500 << 20

// Alerts is the set of currently raised alerts. The zero value is ready to
// use.
type Alerts struct {
	// Logger, if set, gets a line for every change.
	Logger *slog.Logger

	mu     sync.Mutex
	raised map[string]bool
}

// Set raises or clears one alert. The jobs set what they find every minute,
// so only a change is logged, and under the lock, which keeps the lines in the
// order of the changes.
func (a *Alerts) Set(code string, raised bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if raised == a.raised[code] {
		return
	}
	if a.raised == nil {
		a.raised = map[string]bool{}
	}
	// Raised is an error for every kind: each waits for a person, and a
	// syslog server may pass on errors alone.
	level, change := slog.LevelError, "an alert was raised"
	if raised {
		a.raised[code] = true
	} else {
		delete(a.raised, code)
		level, change = slog.LevelInfo, "an alert was cleared"
	}
	if a.Logger != nil {
		a.Logger.LogAttrs(context.Background(), level, change, slog.String("alert", code))
	}
}

// Raised reports whether one alert is raised.
func (a *Alerts) Raised(code string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.raised[code]
}

// List returns the raised alerts in a fixed order. It never returns nil.
func (a *Alerts) List() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	list := make([]string, 0, len(a.raised))
	for code := range a.raised {
		list = append(list, code)
	}
	slices.Sort(list)
	return list
}

// HealthPattern is the pattern of the health route.
const HealthPattern = "GET /healthz"

// Health is the only status route: 200 while the database accepts writes,
// else 503, and no visitor data.
type Health struct {
	Version string
	Alerts  *Alerts
	// Writable returns an error unless the database accepts writes.
	Writable func(ctx context.Context) error
	// NDA returns the SHA-256 of the current NDA text, or an empty string if
	// there is none.
	NDA func(ctx context.Context) (string, error)
	// Look returns the name of the pages' current look.
	Look func() string
}

// Status is the body of the health route. The kiosk page reloads itself
// when Version, NDA or Look differs from what it was rendered with.
type Status struct {
	Status  string   `json:"status"`
	Version string   `json:"version"`
	NDA     string   `json:"nda"`
	Look    string   `json:"look"`
	Alerts  []string `json:"alerts"`
}

func (h Health) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body := Status{Status: "ok", Version: h.Version, Look: h.Look(), Alerts: h.Alerts.List()}
	code := http.StatusOK
	nda, err := h.NDA(r.Context())
	if err == nil {
		err = h.Writable(r.Context())
	}
	body.NDA = nda
	switch {
	case err != nil:
		Note(r.Context(), slog.String("error", err.Error()))
		body.Status = "degraded"
		code = http.StatusServiceUnavailable
	case len(body.Alerts) > 0:
		body.Status = "degraded"
	}
	JSON(w, code, body)
}
