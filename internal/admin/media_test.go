package admin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/settings"
)

// sendMedia uploads a file to a place as the Appearance page's form does.
func (f *fixture) sendMedia(session map[string]string, slot string, file []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.sendForm(MediaPath, session, field("slot", slot), fileNamed("upload.exe", file))
}

// sendBackground sends the background's one form: the choice and, where
// file is not nil, a file in its field, which is otherwise left empty.
func (f *fixture) sendBackground(session map[string]string, mode, color string, file []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	name := ""
	if file != nil {
		name = "background.bin"
	}
	return f.sendForm(BackgroundPath, session, field("background", mode), field("color", color), fileNamed(name, file))
}

const testLogo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#C00"/></svg>`

func TestTheTabletsFirstPageFromTheAppearancePage(t *testing.T) {
	f := setup(t)
	session := f.signIn()
	page := f.request("GET", "/admin/appearance", session, nil).Body.String()
	for _, want := range []string{`action="/admin/appearance/welcome"`, `name="welcome" value=""`, `<h2>Logo (Light Mode)</h2>`, `<h2>Logo (Dark Mode)</h2>`, `<h2>Background</h2>`,
		`action="/admin/appearance/background" enctype="multipart/form-data"`, `value="none" checked`, `accept=".png,.svg,.gif"`} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if strings.Contains(page, `class="media`) || strings.Contains(page, "/appearance/media/remove") {
		t.Error("the page shows a file where there is none")
	}
	look := f.settings.Get().Look

	// A welcome message is set, shown again, and unset.
	w := f.request("POST", "/admin/appearance/welcome", session, url.Values{"welcome": {"  Good to   see you. "}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="welcome" value="Good to see you."`) || f.settings.Get().Welcome != "Good to see you." {
		t.Errorf("a welcome message: %d %q", w.Code, f.settings.Get().Welcome)
	}
	if f.settings.Get().Look == look {
		t.Error("the tablets are not told of the welcome message")
	}
	if w := f.request("POST", "/admin/appearance/welcome", session, url.Values{"welcome": {strings.Repeat("a", 201)}}); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "at most 200 characters") {
		t.Errorf("a welcome message that is too long: %d", w.Code)
	}
	w = f.request("POST", "/admin/appearance/welcome", session, url.Values{"welcome": {" "}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Welcome message removed.") || f.settings.Get().Welcome != "" {
		t.Errorf("no welcome message: %d %q", w.Code, f.settings.Get().Welcome)
	}

	// A logo is kept whatever the browser called it, shown on the page,
	// and served as an image that can run nothing.
	look = f.settings.Get().Look
	w = f.sendMedia(session, media.Logo, []byte(testLogo))
	body := w.Body.String()
	address := regexp.MustCompile(`<img src="(/media/logo-[0-9a-f]{16}\.svg)"`).FindStringSubmatch(body)
	if w.Code != http.StatusOK || address == nil || !strings.Contains(body, "File uploaded.") || !strings.Contains(body, "xml, 1 KB") {
		t.Fatalf("a logo: %d %s", w.Code, body)
	}
	if f.settings.Get().Look == look || f.settings.Get().Media.Logo.URL() != address[1] {
		t.Error("the tablets are not told of the logo")
	}
	served := f.request("GET", address[1], nil, nil)
	if served.Code != http.StatusOK || served.Body.String() != testLogo || served.Header().Get("Content-Type") != "image/svg+xml" ||
		!strings.Contains(served.Header().Get("Content-Security-Policy"), "sandbox") || served.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("the logo as it is served: %d %v", served.Code, served.Header())
	}
	if !strings.Contains(f.logs.String(), `"changed":"media logo"`) {
		t.Errorf("the change was not logged: %s", f.logs)
	}

	// What is not a logo, and a place that is none, change nothing.
	for _, test := range []struct {
		slot, want string
		file       []byte
	}{
		{media.Logo, "A logo must be a PNG, SVG, or GIF file.", []byte("MZ, not a picture")},
		{media.LogoDark, "The file is XML but not an SVG file.", []byte(`<html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>`)},
		{media.Background, "A background must be a PNG, JPEG, or GIF image", []byte(testLogo)},
		{"../logo", "Unknown upload target.", []byte(testLogo)},
		{media.Logo, "Select a file to upload.", nil},
	} {
		w := f.sendMedia(session, test.slot, test.file)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), test.want) {
			t.Errorf("%s: %d", test.want, w.Code)
		}
	}
	if now := f.settings.Get().Media; now.Logo.URL() != address[1] || now.LogoDark.URL() != "" || now.Background.URL() != "" {
		t.Errorf("a refused file was kept: %+v", now)
	}

	// The background has one form and one button: a file that is chosen in
	// it is kept and shown whatever the choice beside it says, and the
	// page then plays a video.
	video := append([]byte("\x1a\x45\xdf\xa3\x9fB\x82\x84webm"), make([]byte, 100)...)
	w = f.sendBackground(session, "none", "#000000", video)
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `<video src="/media/background-`) || !strings.Contains(body, "Background uploaded.") ||
		strings.Count(body, "<button") != strings.Count(page, "<button")+1 || f.settings.Get().Background != settings.BackgroundMedia {
		t.Errorf("a video: %d", w.Code)
	}
	// Without a file the same form saves the choice, and the file stays.
	if w := f.sendBackground(session, "none", "", nil); w.Code != http.StatusOK || f.settings.Get().Background != settings.BackgroundNone || !f.settings.Get().Media.Background.Video {
		t.Errorf("no background, by the form: %d", w.Code)
	}
	if w := f.sendBackground(session, "media", "", nil); w.Code != http.StatusOK || f.settings.Get().Background != settings.BackgroundMedia {
		t.Errorf("the file again, by the form: %d", w.Code)
	}
	// A form that ends inside its file is the browser's doing, said in words.
	for _, path := range []string{MediaPath, BackgroundPath} {
		cut := "--x\r\nContent-Disposition: form-data; name=\"slot\"\r\n\r\nlogo\r\n--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.svg\"\r\n\r\n<svg"
		w := f.request("POST", path, session, nil, func(r *http.Request) {
			r.Body, r.ContentLength = io.NopCloser(strings.NewReader(cut)), int64(len(cut))
			r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
		})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "The upload was incomplete.") {
			t.Errorf("a form cut off in its file, to %s: %d", path, w.Code)
		}
	}
	// More than the route lets through is said in words.
	if w := f.sendBackground(session, "media", "", make([]byte, 3<<20)); w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "exceeds the maximum size of 64 MB") {
		t.Errorf("an upload over the limit: %d", w.Code)
	}

	// The background is a choice of three, and the upload chose the file.
	if now := f.settings.Get(); now.Background != settings.BackgroundMedia {
		t.Errorf("after the upload the background is %q", now.Background)
	}
	w = f.request("POST", "/admin/appearance/background", session, url.Values{"background": {"color"}, "color": {"#3355aa"}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `value="color" checked> Solid color <input type="color" name="color" value="#3355AA"`) ||
		f.settings.Get().Background != settings.BackgroundColor {
		t.Errorf("a color as the background: %d", w.Code)
	}
	for _, form := range []url.Values{{"background": {"color"}, "color": {"red;}"}}, {"background": {"plaid"}}, {}} {
		if w := f.request("POST", "/admin/appearance/background", session, form); w.Code != http.StatusBadRequest || f.settings.Get().Backdrop != "#3355AA" {
			t.Errorf("the background %v: %d", form, w.Code)
		}
	}
	if w := f.request("POST", "/admin/appearance/background", session, url.Values{"background": {"media"}}); w.Code != http.StatusOK || f.settings.Get().Background != settings.BackgroundMedia {
		t.Errorf("the file as the background again: %d", w.Code)
	}

	// Removed, the logo is gone from the page and from its address.
	w = f.request("POST", "/admin/appearance/media/remove", session, url.Values{"slot": {media.Logo}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "File removed.") || strings.Contains(w.Body.String(), address[1]) {
		t.Errorf("removing the logo: %d", w.Code)
	}
	if f.request("GET", address[1], nil, nil).Code != http.StatusNotFound || !f.settings.Get().Media.Background.Video {
		t.Error("the logo is still served, or the background went with it")
	}
}
