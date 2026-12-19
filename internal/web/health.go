package web

import (
	"context"
	"net/http"
	"slices"
	"sync"
)

// The alert codes. An alert appears as a code in the health route, a banner
// on every admin page, and an error in the log. When the list of raised
// alerts changes, it is emailed to the alerts address, if one is set.
const (
	ChainBroken         = "chain_broken"
	UpdateFailed        = "update_failed"
	CertificateExpiring = "certificate_expiring"
	BackupFailed        = "backup_failed"
	DefaultPassword     = "default_password"
	DirectoryFailed     = "directory_failed"
	// The certificate of the Microsoft 365 app registration, which is not
	// the certificate the web server serves.
	M365CertificateExpiring = "m365_certificate_expiring"
	// An email could not be sent, and no email is sent until the problem is
	// fixed.
	MailFailed = "mail_failed"
	// A notification could not be sent to Teams, and no notification is
	// sent until the problem is fixed.
	TeamsFailed = "teams_failed"
	// The syslog collector that receives the forwarded log has been
	// unreachable for five minutes.
	SyslogFailed = "syslog_failed"
	// A visit could not be written to the SharePoint visitor log, and none
	// is written until the problem is fixed.
	SharePointFailed = "sharepoint_failed"
	// The web server did not serve its certificate and settings when the
	// system service last checked them.
	TLSFailed = "tls_failed"
	// Certificates from Let's Encrypt have failed to renew for a day, or a
	// certificate was issued and could not be installed.
	ACMEFailed = "acme_failed"
)

// Alerts is the set of currently raised alerts. The zero value is ready to
// use.
type Alerts struct {
	mu     sync.Mutex
	raised map[string]bool
}

// Set raises or clears one alert.
func (a *Alerts) Set(code string, raised bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.raised == nil {
		a.raised = map[string]bool{}
	}
	if raised {
		a.raised[code] = true
	} else {
		delete(a.raised, code)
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

// Health is the health route, the only status route. It returns 200 while
// the process is up and the database accepts writes, and 503 otherwise. It
// returns no visitor data.
type Health struct {
	Version string
	Alerts  *Alerts
	// Writable returns an error unless the database accepts writes.
	Writable func(ctx context.Context) error
	// NDA returns the id of the current NDA text, or zero if there is none.
	NDA func(ctx context.Context) (int64, error)
	// Look returns the name of the pages' current look.
	Look func() string
}

// Status is the body of the health route. The kiosk page reloads itself
// when Version, NDA or Look differs from what it was rendered with.
type Status struct {
	Status  string   `json:"status"`
	Version string   `json:"version"`
	NDA     int64    `json:"nda"`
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
		body.Status = "degraded"
		code = http.StatusServiceUnavailable
	case len(body.Alerts) > 0:
		body.Status = "degraded"
	}
	JSON(w, code, body)
}
