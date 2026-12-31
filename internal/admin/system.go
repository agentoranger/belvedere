package admin

import (
	"cmp"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/agentoranger/belvedere/internal/system"
)

// What the pages for the web server, its certificate and the update run
// share. Each sends a change request to the job that runs as root (the root
// job, internal/system) and shows its response.

// hostOf returns the host a request was sent to, without the port, and an
// IPv6 address without its brackets, as the list of hostnames holds it.
func hostOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = strings.TrimSuffix(strings.TrimPrefix(r.Host, "["), "]")
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap().WithZone("").String()
	}
	return strings.ToLower(host)
}

// answer is the root job's response, as the pages that send it requests
// show it.
type answer struct {
	// Never marks an installation where the root job has not run yet.
	Never bool
	// Waiting marks a change the root job has not processed yet.
	Waiting bool
	// Problem is what failed, at When: the job goes on reporting a web server
	// change that failed until another one is made.
	Problem string
	When    string
	Caddy   string
	// Pending is a change in force that waits for a browser's confirmation
	// until Until, which is Left whole seconds away: the script counts them
	// down, so that nobody compares clocks.
	Pending *system.Pending
	Until   string
	Left    int
}

func (h *Handler) answer(r *http.Request, state system.State) answer {
	status := state.Status
	status.Alert(h.alerts, h.now())
	a := answer{Never: status.At.IsZero(), Waiting: state.Waiting(), Caddy: status.Web.Capabilities.Caddy}
	if !a.Waiting {
		a.Problem = status.Problem
	}
	a.When = h.when(r, cmp.Or(status.Since, status.At))
	if p := status.Web.Pending; p != nil && !a.Waiting {
		a.Pending, a.Until, a.Left = p, h.when(r, p.Deadline), max(0, int(p.Deadline.Sub(h.now()).Seconds()))
	}
	return a
}

// reload refreshes the page every two seconds while a change waits for the
// root job. The action's notice already mentioned the wait.
func (a answer) reload() int {
	if a.Waiting {
		return 2
	}
	return 0
}

// choice is one value of a fixed list. Off marks it unavailable: the web
// server refuses it, or with Open has not said yet whether it accepts it.
type choice struct {
	system.Option
	On, Off, Open bool
}

func choices(options []system.Option, on []string) []choice {
	list := make([]choice, len(options))
	for i, option := range options {
		list[i] = choice{Option: option, On: slices.Contains(on, option.Value)}
	}
	return list
}

type numberChoice struct {
	Value int
	Label string
	On    bool
}

func minutesWords(minutes int) string {
	if minutes%60 == 0 {
		return counted(minutes/60, "hour")
	}
	return counted(minutes, "minute")
}
