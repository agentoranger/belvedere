//go:build browser

package browsertest

// The browser is driven with the DevTools protocol over a pipe, which needs
// only the standard library.

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// faster shortens every timer delay of a page. It is loaded before the
// page's own script. A delay under 30 seconds is divided by 10: these are
// the delays a test acts within, such as the five seconds for which Undo is
// offered, and half a second is enough time to act even when the machine is
// busy. A delay of 30 seconds or more is divided by 50: these are the
// delays a test only waits for, such as the poll for a new NDA text and the
// reset of an idle screen, and a one-minute wait takes 1.2 seconds.
const faster = `{
	const timeout = window.setTimeout, interval = window.setInterval;
	const sooner = ms => ms / (ms >= 30000 ? 50 : 10);
	window.setTimeout = (fn, ms, ...rest) => timeout(fn, sooner(ms), ...rest);
	window.setInterval = (fn, ms, ...rest) => interval(fn, sooner(ms), ...rest);
}`

// Browser is one headless Chromium process with a single page.
type Browser struct {
	t       *testing.T
	to      *os.File
	from    *bufio.Reader
	next    int
	session string
}

// Start starts a browser that is stopped when the test ends. Its pages run
// their timers faster than a normal browser (see faster). The binary is the
// one named by the CHROMIUM environment variable, or
// chromium-headless-shell by default.
func Start(t *testing.T) *Browser {
	t.Helper()
	path := os.Getenv("CHROMIUM")
	if path == "" {
		path = "chromium-headless-shell"
	}
	// The profile does not use the test's own temporary directory (t.TempDir).
	// The browser's helper processes still write to it for a moment after
	// the browser is killed, and a directory that cannot be removed at once
	// must not fail the test.
	profile, err := os.MkdirTemp("", "browsertest")
	if err != nil {
		t.Fatal(err)
	}
	// The browser reads commands on file descriptor 3 and writes responses
	// on file descriptor 4.
	commandsOut, commandsIn, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	answersOut, answersIn, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(path, "--headless", "--no-sandbox", "--disable-gpu", "--remote-debugging-pipe",
		"--ignore-certificate-errors", "--window-size=1280,800", "--user-data-dir="+profile, "about:blank")
	cmd.ExtraFiles = []*os.File{commandsOut, answersIn}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", path, err)
	}
	commandsOut.Close()
	answersIn.Close()
	// A watchdog kills a browser that hangs, which ends the blocked read in
	// the test.
	watchdog := time.AfterFunc(3*time.Minute, func() { cmd.Process.Kill() })
	t.Cleanup(func() {
		watchdog.Stop()
		cmd.Process.Kill()
		cmd.Wait()
		commandsIn.Close()
		answersOut.Close()
		for range 20 {
			if os.RemoveAll(profile) == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	})

	b := &Browser{t: t, to: commandsIn, from: bufio.NewReaderSize(answersOut, 1<<20)}
	var target struct{ TargetID string }
	b.Call("Target.createTarget", map[string]any{"url": "about:blank"}, &target)
	var attached struct{ SessionID string }
	b.Call("Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &attached)
	b.session = attached.SessionID
	b.Call("Page.enable", nil, nil)
	b.Call("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": faster}, nil)
	return b
}

// Call sends one DevTools protocol command and waits for its response. It
// skips any events and other messages that arrive before the response.
func (b *Browser) Call(method string, params, result any) error {
	b.t.Helper()
	b.next++
	message := map[string]any{"id": b.next, "method": method}
	if params != nil {
		message["params"] = params
	}
	if b.session != "" {
		message["sessionId"] = b.session
	}
	data, err := json.Marshal(message)
	if err != nil {
		b.t.Fatal(err)
	}
	if _, err := b.to.Write(append(data, 0)); err != nil {
		b.t.Fatalf("%s: %v", method, err)
	}
	for {
		raw, err := b.from.ReadBytes(0)
		if err != nil {
			b.t.Fatalf("%s: the browser went away: %v", method, err)
		}
		var answer struct {
			ID     int
			Result json.RawMessage
			Error  *struct{ Message string }
		}
		if err := json.Unmarshal(raw[:len(raw)-1], &answer); err != nil {
			b.t.Fatalf("%s: %v in %s", method, err, raw)
		}
		if answer.ID != b.next {
			continue
		}
		if answer.Error != nil {
			return fmt.Errorf("%s: %s", method, answer.Error.Message)
		}
		if result != nil {
			if err := json.Unmarshal(answer.Result, result); err != nil {
				b.t.Fatalf("%s: %v", method, err)
			}
		}
		return nil
	}
}

// Cookie sets a cookie in the browser with the attributes the service uses
// for its own cookies: scoped to one host, Secure, HttpOnly, and
// SameSite=Lax (sent on a cross-site request only for a top-level
// navigation).
func (b *Browser) Cookie(name, value, origin string) {
	b.t.Helper()
	if err := b.Call("Network.setCookie", map[string]any{
		"name": name, "value": value, "url": origin + "/",
		"secure": true, "httpOnly": true, "sameSite": "Lax",
	}, nil); err != nil {
		b.t.Fatal(err)
	}
}

// Open navigates the page to a URL.
func (b *Browser) Open(address string) {
	b.t.Helper()
	if err := b.Call("Page.navigate", map[string]any{"url": address}, nil); err != nil {
		b.t.Fatal(err)
	}
}

// Eval evaluates an expression in the page and returns its value. If the
// value is a promise, Eval waits for it to settle.
func (b *Browser) Eval(expression string) (any, error) {
	b.t.Helper()
	var out struct {
		Result           struct{ Value any }
		ExceptionDetails *struct {
			Text      string
			Exception struct{ Description string }
		}
	}
	err := b.Call("Runtime.evaluate", map[string]any{
		"expression": expression, "awaitPromise": true, "returnByValue": true,
	}, &out)
	if err != nil {
		return nil, err
	}
	if out.ExceptionDetails != nil {
		return nil, fmt.Errorf("%s: %s %s", expression, out.ExceptionDetails.Text, out.ExceptionDetails.Exception.Description)
	}
	return out.Result.Value, nil
}

// Do evaluates an expression like Eval and fails the test on an error.
func (b *Browser) Do(expression string) any {
	b.t.Helper()
	value, err := b.Eval(expression)
	if err != nil {
		b.t.Fatal(err)
	}
	return value
}

// Wait polls until an expression is true. If it is not true before the
// timeout, Wait fails the test and reports the visible text of the page.
func (b *Browser) Wait(what, expression string, patience time.Duration) {
	b.t.Helper()
	deadline := time.Now().Add(patience)
	for {
		// An error here means the page is between two documents: retry.
		if value, err := b.Eval(expression); err == nil && value == true {
			return
		}
		if time.Now().After(deadline) {
			shown, _ := b.Eval(`(document.querySelector('main > section:not([hidden])')?.id || document.title) + ': ' + document.body.innerText`)
			b.t.Fatalf("waited %s for %s; the page shows %v", patience, what, shown)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Click clicks the first element that matches a selector.
func (b *Browser) Click(selector string) {
	b.t.Helper()
	b.Do(`document.querySelector('` + selector + `').click()`)
}

// Text returns the trimmed text of the first element that matches a
// selector.
func (b *Browser) Text(selector string) string {
	b.t.Helper()
	text, _ := b.Do(`document.querySelector('` + selector + `').textContent`).(string)
	return strings.TrimSpace(text)
}
