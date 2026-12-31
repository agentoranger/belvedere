package admin

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// The Updates page.

type updatesPage struct {
	Version string
	Updates system.Updates
	Days    []choice
	Hours   []numberChoice
	Delays  []numberChoice
	// Next is the next scheduled run, Later the maximum random delay added
	// to it, and Zone the time zone of both.
	Next, Later, Zone string
	Started           string
	// Tag and Changelog are set when the update run follows a GitHub
	// repository.
	Tag, Changelog string
	// Notes, Ended and Failed describe the last run.
	Notes  []string
	Ended  string
	Failed bool
	// Output is the current or last run's output. Busy marks a run in
	// progress or about to start, for which the page offers no second run;
	// Starting marks one that has written no output yet.
	Output   string
	Busy     bool
	Starting bool
	// Answer is empty while Busy, when the run says more.
	Answer answer
	// Components are what runs here, to hold against Advisories, the
	// repository's SECURITY.md on GitHub, or "" if it is not there. Caddy is
	// the web server among them.
	Components []group
	Advisories string
	Caddy      system.Build
}

// hours are the labels of the schedule's 24 hours.
var hours = func() (labels [24]string) {
	for hour := range labels {
		labels[hour] = time.Date(2000, 1, 1, hour, 0, 0, 0, time.UTC).Format("3:04 PM")
	}
	return labels
}()

func (h *Handler) updatesNow(r *http.Request) updatesPage {
	state := h.system.Look()
	return h.updatesData(r, state, state.Request.Updates)
}

// updatesData builds the page. The form holds the stored schedule or the one
// that a rejected form sent; the next run is the stored one's in either case.
func (h *Handler) updatesData(r *http.Request, state system.State, updates system.Updates) updatesPage {
	status := state.Status
	// Read before what a run leaves behind: a page that shows a run as ended
	// is not polled again, so it must have all of that.
	progress := h.system.Progress(state, h.now())
	// The schedule uses the container's time zone.
	zone := zoneNamed(status.Zone, h.settings.Get().Zone())
	// Of an outcome that cannot be read, the page shows only the alert.
	outcome, _ := h.system.Outcome()
	h.alerts.Set(web.UpdateFailed, outcome.Failed)
	parts := h.installed(status.Web.Capabilities)
	page := updatesPage{
		Version: h.version, Updates: updates, Days: choices(system.Days, updates.Days), Zone: zone.String(),
		Started: h.when(r, status.Updated), Notes: outcome.Notes, Failed: outcome.Failed, Ended: h.when(r, outcome.Ended),
		Output: progress.Output, Busy: progress.Busy, Starting: progress.Starting,
		Components: h.components(r, parts, status.Web.Capabilities), Caddy: parts.Caddy,
	}
	for value, label := range hours {
		page.Hours = append(page.Hours, numberChoice{Value: value, Label: label, On: value == updates.Hour})
	}
	// A release's page on GitHub holds its section of the changelog.
	if status.Repository != "" {
		page.Advisories = status.Repository + "/blob/main/SECURITY.md"
	}
	if tag, _, _ := strings.Cut(h.version, "-"); status.Repository != "" && strings.HasPrefix(tag, "v") {
		page.Tag, page.Changelog = tag, status.Repository+"/releases/tag/"+tag
	}
	for _, minutes := range system.Delays {
		label := "None"
		if minutes > 0 {
			label = "Up to " + minutesWords(minutes)
		}
		page.Delays = append(page.Delays, numberChoice{Value: minutes, Label: label, On: minutes == updates.Delay})
	}
	stored := state.Request.Updates
	stored.Automatic = stored.Automatic && !state.Unread
	if stored.Delay > 0 {
		page.Later = minutesWords(stored.Delay)
	}
	now, started := h.now().In(zone), status.Scheduled
	if status.At.IsZero() {
		started = stored.Unstarted(now)
	}
	// A run that waits starts at the end of its random delay, which this time
	// has in it. One that could not start then is tried every minute.
	at := now.Truncate(time.Minute).Add(time.Minute)
	if status.Due.After(at) {
		at = status.Due
	}
	if stored.Waited(at, started, status.Due) {
		page.Next, page.Later = timeIn(h.viewer(r), at), ""
	} else if next, ok := stored.Next(now, started); ok {
		page.Next = timeIn(h.viewer(r), next)
	}
	if !page.Busy {
		page.Answer = h.answer(r, state)
	}
	return page
}

func (p updatesPage) reload() int {
	if p.Busy {
		return 2
	}
	return p.Answer.reload()
}

func (h *Handler) updatesPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.updatesNow(r))
}

func (h *Handler) saveUpdates(w http.ResponseWriter, r *http.Request, user store.User) {
	wanted := system.Updates{Automatic: ticked(r, "automatic"), Hour: number(r, "hour"), Delay: number(r, "delay"), Days: r.PostForm["day"]}
	err := h.system.SaveUpdates(wanted)
	if h.unsaved(w, r, user, err, func() content { return h.updatesData(r, h.system.Look(), wanted) }) {
		return
	}
	changed(r, "update schedule")
	said := "Successfully saved the schedule."
	if !wanted.Automatic {
		said = "Successfully disabled automatic updates. No updates are installed, including security updates, until Update now is selected."
	}
	h.reply(w, r, user, http.StatusOK, h.updatesNow(r), said)
}

// updateNow requests an update run, which the root job starts within a
// second or two. While a run or check is in progress no second one is
// requested, because it would only start after the first finished.
func (h *Handler) updateNow(w http.ResponseWriter, r *http.Request, user store.User) {
	h.startRun(w, r, user, h.system.UpdateNow, "update now", "the update")
}

func (h *Handler) checkForUpdates(w http.ResponseWriter, r *http.Request, user store.User) {
	h.startRun(w, r, user, h.system.CheckNow, "check for updates", "the update check")
}

// startRun asks the root job for a run, named in the log by what and on the
// page by its object. A run would wait for a web server change that is not
// confirmed yet, longer than the page shows it as started.
func (h *Handler) startRun(w http.ResponseWriter, r *http.Request, user store.User, ask func() error, what, object string) {
	code, said := http.StatusOK, "Successfully started "+object+". Progress is displayed on this page."
	if state := h.system.Look(); h.system.Progress(state, h.now()).Busy {
		code, said = http.StatusConflict, "Failed to start "+object+": an update or update check is already in progress."
	} else if h.answer(r, state).Pending != nil {
		code, said = http.StatusConflict, "Failed to start "+object+": a web server change is waiting for confirmation."
	} else if err := ask(); errors.Is(err, system.ErrNewer) {
		code, said = http.StatusConflict, err.Error()
	} else if err != nil {
		h.fail(w, r, user, err)
		return
	} else {
		changed(r, what)
	}
	h.respond(w, r, user, code, h.updatesNow(r), said)
}
