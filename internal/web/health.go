package web

import (
	"context"
	"io/fs"
	"net/http"
	"slices"
	"strings"
	"sync"
)

// The alert codes. An alert is a code in the health route, a banner on every
// admin page, and an error in the log, and a change of their list is mailed
// to the alerts address where there is one.
const (
	ChainBroken         = "chain_broken"
	UpdateFailed        = "update_failed"
	CertificateExpiring = "certificate_expiring"
	BackupFailed        = "backup_failed"
	DefaultPassword     = "default_password"
	DirectoryFailed     = "directory_failed"
	// The certificate of the registration with Microsoft 365, which is not
	// the one the web server serves.
	M365CertificateExpiring = "m365_certificate_expiring"
	// A message could not be sent, and none leaves until that is put right.
	MailFailed = "mail_failed"
	// A notification could not be sent to Teams, and none leaves until that
	// is put right.
	TeamsFailed = "teams_failed"
	// The collector the log is forwarded to has taken no line for longer
	// than an installation waits.
	SyslogFailed = "syslog_failed"
	// SharePoint did not take a visit for its visitor log, and takes none
	// until that is put right.
	SharePointFailed = "sharepoint_failed"
)

// Alerts is the set of alerts that are raised now. The zero value is ready.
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

// List returns the raised alerts in a fixed order, and never nil.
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

// HealthPattern is the pattern of the one status route.
const HealthPattern = "GET /healthz"

// Health is the one status route. It answers 200 while the process is up and
// the database takes a write, and 503 otherwise. It returns no visitor data.
type Health struct {
	Version string
	Alerts  *Alerts
	// Writable reports whether the database takes a write.
	Writable func(ctx context.Context) error
	// NDA returns the id of the current NDA text, zero while there is none.
	NDA func(ctx context.Context) (int64, error)
	// Look returns the name of the look the pages have now.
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
	body := Status{Status: "ok", Version: h.Version, Alerts: h.Alerts.List()}
	if h.Look != nil {
		body.Look = h.Look()
	}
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

// StaticPattern is the pattern of the embedded files.
const StaticPattern = "GET /static/{version}/{file}"

// Static serves the embedded files under the build's version, so that a new
// release busts every cache with no hashing step: a file is immutable under
// its version, and another version's path is not found.
func Static(version string, files fs.FS) http.Handler {
	server := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A name with a slash in it, which an encoded one brings, is no file
		// of this folder: the file server would answer it with a listing.
		if r.PathValue("version") != version || strings.Contains(r.PathValue("file"), "/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + r.PathValue("file")
		server.ServeHTTP(w, r2)
	})
}
