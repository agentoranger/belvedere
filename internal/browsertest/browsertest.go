//go:build browser

package browsertest

// Chromium is driven with its DevTools protocol over a pipe, and Firefox with
// WebDriver BiDi over a WebSocket. The messages of both are JSON of one form,
// and need only the standard library.

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// faster shortens every timer delay of a page, ahead of the page's own
// script. A delay under 30 seconds is one a test acts within, such as Undo's
// five seconds: divided by 10, since half a second is enough even on a busy
// machine. A longer one a test only waits for, such as the NDA poll or the
// idle reset: divided by 50.
const faster = `{
	const timeout = window.setTimeout, interval = window.setInterval;
	const sooner = ms => ms / (ms >= 30000 ? 50 : 10);
	window.setTimeout = (fn, ms, ...rest) => timeout(fn, sooner(ms), ...rest);
	window.setInterval = (fn, ms, ...rest) => interval(fn, sooner(ms), ...rest);
}`

// Browser is one headless browser process with a single page.
type Browser struct {
	t *testing.T
	// send gives the browser a message, and receive waits for its next one.
	send    func([]byte) error
	receive func() ([]byte, error)
	next    int
	// session is Chromium's name for the page, and context Firefox's. The
	// other browser's is empty.
	session, context string
}

// Each runs a test in Chromium and in Firefox: one of what a browser decides
// by itself, as how it lays a page out, scrolls to the focus or ends a request.
func Each(t *testing.T, test func(*testing.T, *Browser)) {
	for name, start := range map[string]func(*testing.T) *Browser{"Chromium": Start, "Firefox": firefox} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			test(t, start(t))
		})
	}
}

// Start starts a Chromium that is stopped when the test ends. Its pages run
// their timers faster than a normal browser (see faster). The binary is the
// one named by the CHROMIUM environment variable, or
// chromium-headless-shell by default.
func Start(t *testing.T) *Browser {
	t.Helper()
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
	t.Cleanup(func() {
		commandsIn.Close()
		answersOut.Close()
	})
	cmd := exec.Command(cmp.Or(os.Getenv("CHROMIUM"), "chromium-headless-shell"),
		"--headless", "--no-sandbox", "--disable-gpu", "--remote-debugging-pipe",
		"--ignore-certificate-errors", "--window-size=1280,800", "--user-data-dir="+profile(t), "about:blank")
	cmd.ExtraFiles = []*os.File{commandsOut, answersIn}
	run(t, cmd)
	commandsOut.Close()
	answersIn.Close()

	// A zero byte ends each message.
	from := bufio.NewReaderSize(answersOut, 1<<20)
	b := &Browser{t: t,
		send: func(message []byte) error {
			_, err := commandsIn.Write(append(message, 0))
			return err
		},
		receive: func() ([]byte, error) {
			message, err := from.ReadBytes(0)
			return bytes.TrimSuffix(message, []byte{0}), err
		}}
	var target struct{ TargetID string }
	b.must("Target.createTarget", map[string]any{"url": "about:blank"}, &target)
	var attached struct{ SessionID string }
	b.must("Target.attachToTarget", map[string]any{"targetId": target.TargetID, "flatten": true}, &attached)
	b.session = attached.SessionID
	b.must("Page.enable", nil, nil)
	b.must("Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": faster}, nil)
	return b
}

// firefox starts a Firefox ESR as Start does a Chromium.
func firefox(t *testing.T) *Browser {
	t.Helper()
	folder := profile(t)
	cmd := exec.Command("firefox-esr", "--headless", "--profile", folder, "--remote-debugging-port=0", "about:blank")
	// It also writes outside its profile, into the user's folder.
	cmd.Env = append(os.Environ(), "HOME="+folder)
	run(t, cmd)
	// It takes a free port, and names it in this file once it listens.
	var at struct {
		Port int `json:"ws_port"`
	}
	for deadline := time.Now().Add(time.Minute); at.Port == 0; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("Firefox did not listen within a minute")
		}
		if text, err := os.ReadFile(filepath.Join(folder, "WebDriverBiDiServer.json")); err == nil {
			_ = json.Unmarshal(text, &at)
		}
	}
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", at.Port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	from := bufio.NewReaderSize(conn, 1<<20)
	fmt.Fprintf(conn, "GET /session HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"+
		"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: MDEyMzQ1Njc4OWFiY2RlZg==\r\n\r\n", conn.RemoteAddr())
	if answer, err := http.ReadResponse(from, nil); err != nil || answer.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("Firefox refused the WebSocket: %+v %v", answer, err)
	}

	// Each message is one frame: 0x81, its length in the shortest of three
	// forms, for one to the browser a mask that is not zero, and the text.
	b := &Browser{t: t,
		send: func(message []byte) error {
			frame := []byte{0x81}
			switch size := len(message); {
			case size < 126:
				frame = append(frame, 0x80|byte(size))
			case size < 1<<16:
				frame = binary.BigEndian.AppendUint16(append(frame, 0x80|126), uint16(size))
			default:
				frame = binary.BigEndian.AppendUint64(append(frame, 0x80|127), uint64(size))
			}
			frame = append(frame, 1, 1, 1, 1)
			for _, c := range message {
				frame = append(frame, c^1)
			}
			_, err := conn.Write(frame)
			return err
		},
		receive: func() ([]byte, error) {
			var head struct{ Kind, Size uint8 }
			if err := binary.Read(from, binary.BigEndian, &head); err != nil {
				return nil, err
			}
			size, short := uint64(head.Size), uint16(0)
			switch head.Size {
			case 126:
				_ = binary.Read(from, binary.BigEndian, &short)
				size = uint64(short)
			case 127:
				_ = binary.Read(from, binary.BigEndian, &size)
			}
			message := make([]byte, size)
			_, err := io.ReadFull(from, message)
			return message, err
		}}
	b.must("session.new", map[string]any{"capabilities": map[string]any{"alwaysMatch": map[string]any{"acceptInsecureCerts": true}}}, nil)
	// The first tab leaves the focus in the address bar, where no control of a
	// page matches :focus. A new tab takes it.
	var tab struct{ Context string }
	b.must("browsingContext.create", map[string]any{"type": "tab"}, &tab)
	b.context = tab.Context
	b.must("script.addPreloadScript", map[string]any{"functionDeclaration": "() => " + faster}, nil)
	b.Resize(1280, 800)
	return b
}

// profile makes the folder of a browser's profile. Not t.TempDir: the
// browser's helpers write to it for a moment after the kill, and a folder
// that cannot be removed at once must not fail the test.
func profile(t *testing.T) string {
	t.Helper()
	folder, err := os.MkdirTemp("", "browsertest")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for range 20 {
			if os.RemoveAll(folder) == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	return folder
}

// run starts a browser that ends with the test. A watchdog kills one that
// hangs, which ends the blocked read in the test.
func run(t *testing.T, cmd *exec.Cmd) {
	t.Helper()
	// The binary can be a script that starts the browser: they and the
	// browser's helpers are one process group, so that all of them end.
	// Firefox's crash helper leaves the group, and ends by itself once Firefox
	// is gone.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", cmd.Path, err)
	}
	kill := func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	watchdog := time.AfterFunc(3*time.Minute, kill)
	t.Cleanup(func() {
		watchdog.Stop()
		kill()
		cmd.Wait()
	})
}

// Call sends one command of the browser's own protocol and waits for its
// response. It skips any events and other messages that arrive before it.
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
	if err := b.send(data); err != nil {
		b.t.Fatalf("%s: %v", method, err)
	}
	for {
		raw, err := b.receive()
		if err != nil {
			b.t.Fatalf("%s: the browser went away: %v", method, err)
		}
		// Chromium puts an error's message into it, and Firefox beside it.
		var answer struct {
			ID            int
			Result, Error json.RawMessage
			Message       string
		}
		if err := json.Unmarshal(raw, &answer); err != nil {
			b.t.Fatalf("%s: %v in %s", method, err, raw)
		}
		if answer.ID != b.next {
			continue
		}
		if answer.Error != nil {
			return fmt.Errorf("%s: %s %s", method, answer.Error, answer.Message)
		}
		if result != nil {
			if err := json.Unmarshal(answer.Result, result); err != nil {
				b.t.Fatalf("%s: %v", method, err)
			}
		}
		return nil
	}
}

// must sends a command like Call and fails the test on an error.
func (b *Browser) must(method string, params, result any) {
	b.t.Helper()
	if err := b.Call(method, params, result); err != nil {
		b.t.Fatal(err)
	}
}

// Cookie sets a cookie with the attributes of the service's own cookies:
// host-only, Secure, HttpOnly and SameSite=Lax.
func (b *Browser) Cookie(name, value, origin string) {
	b.t.Helper()
	if b.session != "" {
		b.must("Network.setCookie", map[string]any{
			"name": name, "value": value, "url": origin + "/",
			"secure": true, "httpOnly": true, "sameSite": "Lax",
		}, nil)
		return
	}
	at, err := url.Parse(origin)
	if err != nil {
		b.t.Fatal(err)
	}
	b.must("storage.setCookie", map[string]any{"cookie": map[string]any{
		"name": name, "value": map[string]any{"type": "string", "value": value}, "domain": at.Hostname(), "path": "/",
		"secure": true, "httpOnly": true, "sameSite": "lax",
	}}, nil)
}

// Resize gives the page's window a size in CSS pixels.
func (b *Browser) Resize(width, height int) {
	b.t.Helper()
	if b.session != "" {
		b.must("Emulation.setDeviceMetricsOverride", map[string]any{"width": width, "height": height, "deviceScaleFactor": 1, "mobile": false}, nil)
		return
	}
	b.must("browsingContext.setViewport", map[string]any{"context": b.context,
		"viewport": map[string]any{"width": width, "height": height}, "devicePixelRatio": 1}, nil)
}

// Open navigates the page to a URL.
func (b *Browser) Open(address string) {
	b.t.Helper()
	if b.session != "" {
		b.must("Page.navigate", map[string]any{"url": address}, nil)
		return
	}
	b.must("browsingContext.navigate", map[string]any{"context": b.context, "url": address, "wait": "interactive"}, nil)
}

// Eval evaluates an expression in the page and returns its value. If the
// value is a promise, Eval waits for it to settle. A test that also runs in
// Firefox asks for a text, a number or a truth value: Firefox describes a
// list or an object in a form of its own.
func (b *Browser) Eval(expression string) (any, error) {
	b.t.Helper()
	method, params := "Runtime.evaluate", map[string]any{"expression": expression, "awaitPromise": true, "returnByValue": true}
	if b.session == "" {
		method, params = "script.evaluate", map[string]any{"expression": expression, "awaitPromise": true, "target": map[string]any{"context": b.context}}
	}
	var out struct {
		Result           struct{ Value any }
		ExceptionDetails *struct {
			Text      string
			Exception struct{ Description string }
		}
	}
	if err := b.Call(method, params, &out); err != nil {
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

// Press presses the mouse at a point of the window, given in CSS pixels, and
// releases it. Unlike Click, it gives the focus to what is there.
func (b *Browser) Press(x, y float64) {
	b.t.Helper()
	if b.session != "" {
		for _, kind := range []string{"mousePressed", "mouseReleased"} {
			b.must("Input.dispatchMouseEvent", map[string]any{"type": kind, "x": x, "y": y, "button": "left", "clickCount": 1}, nil)
		}
		return
	}
	b.must("input.performActions", map[string]any{"context": b.context, "actions": []any{map[string]any{
		"type": "pointer", "id": "mouse", "actions": []any{
			map[string]any{"type": "pointerMove", "x": int(x), "y": int(y)},
			map[string]any{"type": "pointerDown", "button": 0},
			map[string]any{"type": "pointerUp", "button": 0},
		},
	}}}, nil)
}

// Enter presses the Enter key and releases it, in the element that has the
// focus. Unlike an event made by a script, it does what the browser does
// for the key, such as submitting a field's form.
func (b *Browser) Enter() {
	b.t.Helper()
	if b.session != "" {
		for _, kind := range []string{"keyDown", "keyUp"} {
			b.must("Input.dispatchKeyEvent", map[string]any{"type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "text": "\r"}, nil)
		}
		return
	}
	// WebDriver's code point for the Enter key.
	const enter = "\uE007"
	b.must("input.performActions", map[string]any{"context": b.context, "actions": []any{map[string]any{
		"type": "key", "id": "keyboard", "actions": []any{
			map[string]any{"type": "keyDown", "value": enter},
			map[string]any{"type": "keyUp", "value": enter},
		},
	}}}, nil)
}

// Text returns the trimmed text of the first element that matches a
// selector.
func (b *Browser) Text(selector string) string {
	b.t.Helper()
	text, _ := b.Do(`document.querySelector('` + selector + `').textContent`).(string)
	return strings.TrimSpace(text)
}
