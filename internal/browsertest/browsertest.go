//go:build browser

package browsertest

// The browser is driven over the DevTools protocol through a pipe, which
// needs nothing but the standard library.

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

// faster divides every timer of a page by ten, so that a wait of a minute is
// tested in six seconds. It is loaded before the page's own script.
const faster = `{
	const timeout = window.setTimeout, interval = window.setInterval;
	window.setTimeout = (fn, ms, ...rest) => timeout(fn, ms / 10, ...rest);
	window.setInterval = (fn, ms, ...rest) => interval(fn, ms / 10, ...rest);
}`

// Browser is one headless Chromium and the one page it shows.
type Browser struct {
	t       *testing.T
	to      *os.File
	from    *bufio.Reader
	next    int
	session string
}

// Start starts a browser that ends with the test. Its pages run their
// timers ten times as fast as a person's browser does. The program is the
// one CHROMIUM names, or chromium-headless-shell.
func Start(t *testing.T) *Browser {
	t.Helper()
	path := os.Getenv("CHROMIUM")
	if path == "" {
		path = "chromium-headless-shell"
	}
	// The profile is not the test's own temporary folder: the browser's
	// helpers still write to it for a moment after the browser is ended,
	// and a folder that cannot be removed at once is no failure of the page.
	profile, err := os.MkdirTemp("", "browsertest")
	if err != nil {
		t.Fatal(err)
	}
	// The browser reads commands on its descriptor 3 and answers on 4.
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
	// A browser that hangs is ended, which ends the read the test waits in.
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

// Call sends one command of the DevTools protocol and waits for its answer,
// passing over the events the browser sends in between.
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

// Cookie gives the browser a cookie as the service sets its own: for the
// one host, over HTTPS only, out of a script's reach, and sent along from
// another site only with an arrival at a page.
func (b *Browser) Cookie(name, value, origin string) {
	b.t.Helper()
	if err := b.Call("Network.setCookie", map[string]any{
		"name": name, "value": value, "url": origin + "/",
		"secure": true, "httpOnly": true, "sameSite": "Lax",
	}, nil); err != nil {
		b.t.Fatal(err)
	}
}

// Open goes to an address.
func (b *Browser) Open(address string) {
	b.t.Helper()
	if err := b.Call("Page.navigate", map[string]any{"url": address}, nil); err != nil {
		b.t.Fatal(err)
	}
}

// Eval runs an expression in the page and returns its value. A promise is
// waited for.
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

// Do runs an expression that has to work.
func (b *Browser) Do(expression string) any {
	b.t.Helper()
	value, err := b.Eval(expression)
	if err != nil {
		b.t.Fatal(err)
	}
	return value
}

// Wait waits until an expression is true, and fails the test with what the
// page shows when it does not become so.
func (b *Browser) Wait(what, expression string, patience time.Duration) {
	b.t.Helper()
	deadline := time.Now().Add(patience)
	for {
		// An error here is a page between two documents: look again.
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

// Click clicks the first element a selector finds.
func (b *Browser) Click(selector string) {
	b.t.Helper()
	b.Do(`document.querySelector('` + selector + `').click()`)
}

// Text returns the text of the first element a selector finds.
func (b *Browser) Text(selector string) string {
	b.t.Helper()
	text, _ := b.Do(`document.querySelector('` + selector + `').textContent`).(string)
	return strings.TrimSpace(text)
}
