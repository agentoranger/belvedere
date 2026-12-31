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

// sendMedia uploads a file to a media slot as the Appearance form does.
func (f *fixture) sendMedia(session map[string]string, slot string, file []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.sendForm(mediaPath, session, field("slot", slot), fileNamed("upload.exe", file))
}

// sendBackground submits the background form; a nil file leaves the file
// field empty.
func (f *fixture) sendBackground(session map[string]string, mode, color string, file []byte) *httptest.ResponseRecorder {
	f.t.Helper()
	name := ""
	if file != nil {
		name = "background.bin"
	}
	return f.sendForm(backgroundPath, session, field("background", mode), field("color", color), fileNamed(name, file))
}

const testLogo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10" fill="#C00"/></svg>`

func TestAppearancePageWelcomeLogoAndBackground(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	page := f.request("GET", "/admin/appearance", session, nil).Body.String()
	for _, want := range []string{`action="/admin/appearance/welcome"`, `name="welcome" value=""`, `<h2>Logo (Light Mode)</h2>`, `<h2>Logo (Dark Mode)</h2>`, `<h2>Background</h2>`,
		`action="/admin/appearance/background" enctype="multipart/form-data"`, `value="none" checked`, `accept=".png,.jpg,.jpeg,.svg,.gif,.webp"`, `<p class="note">PNG, JPEG, SVG, GIF, or WebP.</p>`, `<p class="note">Maximum 1 MB.</p>`,
		`accept=".png,.jpg,.jpeg,.gif,.webp,.mp4,.webm"`, `<p class="note">PNG, JPEG, or WebP: maximum 8 MB.</p>`, `<p class="note">GIF, MP4, or WebM: maximum 64 MB.</p>`} {
		if !strings.Contains(page, want) {
			t.Errorf("the Appearance page does not contain %s", want)
		}
	}
	if strings.Contains(page, `class="media`) || strings.Contains(page, "/appearance/media/remove") {
		t.Error("the Appearance page shows an uploaded file or a remove form before any file was uploaded")
	}
	look := f.settings.Get().Look

	// A welcome message is saved, shown in the form, and removed.
	w := f.request("POST", "/admin/appearance/welcome", session, url.Values{"welcome": {"  Good to   see you. "}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `name="welcome" value="Good to see you."`) || f.settings.Get().Welcome != "Good to see you." {
		t.Errorf("saving a welcome message: status %d, stored message %q; want 200 and \"Good to see you.\" stored and shown in the form", w.Code, f.settings.Get().Welcome)
	}
	if !strings.Contains(w.Body.String(), `role="status">Successfully saved the welcome message.`) {
		t.Errorf("saving a welcome message: the page does not report \"Successfully saved the welcome message.\": %s", w.Body)
	}
	if f.settings.Get().Look == look {
		t.Error("the look name did not change with the welcome message, so a tablet would not reload its page")
	}
	if w := f.request("POST", "/admin/appearance/welcome", session, url.Values{"welcome": {strings.Repeat("a", 201)}}); w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "at most 200 characters") || !strings.Contains(w.Body.String(), `name="welcome" value="`+strings.Repeat("a", 201)+`"`) {
		t.Errorf("saving a welcome message of 201 characters: status %d; want 400, \"at most 200 characters\" and the message in the form as it was sent", w.Code)
	}
	w = f.request("POST", "/admin/appearance/welcome", session, url.Values{"welcome": {" "}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully removed the welcome message.") || f.settings.Get().Welcome != "" {
		t.Errorf("saving a blank welcome message: status %d, stored message %q; want 200, \"Successfully removed the welcome message.\" and no stored message", w.Code, f.settings.Get().Welcome)
	}

	// A logo is stored whatever its file name, and served as an image that
	// cannot run scripts.
	look = f.settings.Get().Look
	w = f.sendMedia(session, media.Logo, []byte(testLogo))
	body := w.Body.String()
	address := regexp.MustCompile(`<img src="(/media/logo-[0-9a-f]{16}\.svg)"`).FindStringSubmatch(body)
	if w.Code != http.StatusOK || address == nil || !strings.Contains(body, "Successfully uploaded the file.") || !strings.Contains(body, "xml, 1 KB") {
		t.Fatalf("uploading a logo: status %d, body %s; want 200, \"Successfully uploaded the file.\", an image at /media/logo-<16 hex digits>.svg, and the description \"xml, 1 KB\"", w.Code, body)
	}
	if f.settings.Get().Look == look || f.settings.Get().Media.Logo.URL() != address[1] {
		t.Error("the look name did not change with the uploaded logo, or the settings hold a different logo URL than the page shows")
	}
	served := f.request("GET", address[1], nil, nil)
	if served.Code != http.StatusOK || served.Body.String() != testLogo || served.Header().Get("Content-Type") != "image/svg+xml" ||
		!strings.Contains(served.Header().Get("Content-Security-Policy"), "sandbox") || served.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("GET of the logo URL: status %d, headers %v; want 200, the uploaded bytes, Content-Type image/svg+xml, a Content-Security-Policy with sandbox, and X-Content-Type-Options nosniff", served.Code, served.Header())
	}
	if !strings.Contains(f.logs.String(), `"changed":"media logo"`) {
		t.Errorf("the log lacks \"changed\":\"media logo\": %s", f.logs)
	}

	// An invalid file, and an unknown slot, change nothing.
	for _, test := range []struct {
		slot, want string
		file       []byte
	}{
		{media.Logo, "A logo must be a PNG, JPEG, SVG, GIF, or WebP file.", []byte("MZ, not a picture")},
		{media.LogoDark, "The file is XML but not an SVG file.", []byte(`<html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>`)},
		{media.Background, "A background must be a PNG, JPEG, GIF, or WebP image, or an MP4 or WebM video.", []byte(testLogo)},
		{"../logo", "Unknown upload target.", []byte(testLogo)},
		{media.Logo, "Select a file to upload.", nil},
	} {
		w := f.sendMedia(session, test.slot, test.file)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), test.want) {
			t.Errorf("uploading an invalid file to the slot %q: status %d, body %s; want 400 and the message %q", test.slot, w.Code, w.Body, test.want)
		}
	}
	// A non-upload form gets an error message, not an empty response.
	if w := f.request("POST", mediaPath, session, url.Values{"slot": {media.Logo}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">Failed to read the upload: the request is not a file upload. Try again.`) {
		t.Errorf("posting a form without multipart encoding to %s: status %d, body %s; want 400 and the alert \"Failed to read the upload: the request is not a file upload. Try again.\"", mediaPath, w.Code, w.Body)
	}
	if now := f.settings.Get().Media; now.Logo.URL() != address[1] || now.LogoDark.URL() != "" || now.Background.URL() != "" {
		t.Errorf("a rejected upload changed the stored media: %+v", now)
	}

	// The one background form stores and uses a selected file whatever the
	// choice beside it, and the page plays the video.
	video := append([]byte("\x1a\x45\xdf\xa3\x9fB\x82\x84webm"), make([]byte, 100)...)
	w = f.sendBackground(session, "none", "#000000", video)
	if body := w.Body.String(); w.Code != http.StatusOK || !strings.Contains(body, `<video src="/media/background-`) || !strings.Contains(body, "Successfully uploaded the background.") ||
		strings.Count(body, "<button") != strings.Count(page, "<button")+1 || f.settings.Get().Background != settings.BackgroundMedia {
		t.Errorf("uploading a video as the background: status %d, %d buttons on the page (%d before the upload), background setting %q, body %s; want 200, a video element, \"Successfully uploaded the background.\", one more button on the page, and the background set to the file",
			w.Code, strings.Count(body, "<button"), strings.Count(page, "<button"), f.settings.Get().Background, body)
	}
	// Without a file it saves the choice and keeps the stored file.
	w = f.sendBackground(session, "none", "", nil)
	if w.Code != http.StatusOK || f.settings.Get().Background != settings.BackgroundNone || !f.settings.Get().Media.Background.Video {
		t.Errorf("saving the choice of no background without a file: status %d, background setting %q, stored file is a video: %v; want 200, the background set to none, and the stored video kept",
			w.Code, f.settings.Get().Background, f.settings.Get().Media.Background.Video)
	}
	if !strings.Contains(w.Body.String(), `role="status">Successfully saved the background.`) {
		t.Errorf("saving the choice of no background without a file: the page does not report \"Successfully saved the background.\": %s", w.Body)
	}
	if w := f.sendBackground(session, "media", "", nil); w.Code != http.StatusOK || f.settings.Get().Background != settings.BackgroundMedia {
		t.Errorf("saving the choice of the stored file without a new file: status %d, background setting %q; want 200 and the background set to the file", w.Code, f.settings.Get().Background)
	}
	// A multipart body that is cut short, in its file or in a field before
	// that, gets a plain error message.
	const whole = "--x\r\nContent-Disposition: form-data; name=\"slot\"\r\n\r\nlogo\r\n--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.svg\"\r\n\r\n<svg"
	for _, path := range []string{mediaPath, backgroundPath, certificatePath, "/admin/auditing/certificate"} {
		for _, cut := range []string{whole, whole[:strings.Index(whole, "ogo")]} {
			w := f.request("POST", path, session, nil, func(r *http.Request) {
				r.Body, r.ContentLength = io.NopCloser(strings.NewReader(cut)), int64(len(cut))
				r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
			})
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Failed to read the upload: the transfer was incomplete.") {
				t.Errorf("posting a multipart body to %s that ends with %q: status %d, body %s; want 400 and \"Failed to read the upload: the transfer was incomplete.\"", path, cut[len(cut)-4:], w.Code, w.Body)
			}
		}
	}
	// An upload over the route's size limit gets a plain error message.
	if w := f.sendBackground(session, "media", "", make([]byte, 3<<20)); w.Code != http.StatusRequestEntityTooLarge || !strings.Contains(w.Body.String(), "exceeds the maximum size of 64 MB") {
		t.Errorf("uploading a file over the route's size limit: status %d; want 413 and \"exceeds the maximum size of 64 MB\"", w.Code)
	}

	// The rejected uploads left the stored file selected.
	if now := f.settings.Get(); now.Background != settings.BackgroundMedia {
		t.Errorf("the background choice after the rejected uploads is %q, want settings.BackgroundMedia", now.Background)
	}
	w = f.sendBackground(session, "color", "#3355aa", nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `value="color" checked> Solid color <input type="color" name="color" value="#3355AA"`) ||
		f.settings.Get().Background != settings.BackgroundColor {
		t.Errorf("selecting a solid color as the background: status %d, background setting %q, body %s; want 200, the color #3355AA in the form, and the background set to the color", w.Code, f.settings.Get().Background, w.Body)
	}
	for _, form := range [][2]string{{"color", "red;}"}, {"plaid", ""}, {"", ""}} {
		if w := f.sendBackground(session, form[0], form[1], nil); w.Code != http.StatusBadRequest || f.settings.Get().Backdrop != "#3355AA" {
			t.Errorf("posting the invalid background choice %q with the color %q: status %d, backdrop color %q; want 400 and the backdrop color still #3355AA", form[0], form[1], w.Code, f.settings.Get().Backdrop)
		}
	}
	// The form is always multipart; the same fields as a plain form are
	// refused as an unreadable upload, and nothing is saved.
	w = f.request("POST", backgroundPath, session, url.Values{"background": {"color"}, "color": {"#112233"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">Failed to read the upload: the request is not a file upload. Try again.`) || f.settings.Get().Backdrop != "#3355AA" {
		t.Errorf("posting the background as a plain form: status %d, backdrop color %q, body %s; want 400, \"Failed to read the upload: the request is not a file upload. Try again.\" and the backdrop color still #3355AA", w.Code, f.settings.Get().Backdrop, w.Body)
	}
	if w := f.sendBackground(session, "media", "", nil); w.Code != http.StatusOK || f.settings.Get().Background != settings.BackgroundMedia {
		t.Errorf("selecting the stored file as the background again: status %d, background setting %q; want 200 and the background set to the file", w.Code, f.settings.Get().Background)
	}

	// A removed logo disappears from the page, and its URL returns 404.
	w = f.request("POST", "/admin/appearance/media/remove", session, url.Values{"slot": {media.Logo}})
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully removed the file.") || strings.Contains(w.Body.String(), address[1]) {
		t.Errorf("removing the logo: status %d, body %s; want 200, \"Successfully removed the file.\" and no logo URL (%s) on the page", w.Code, w.Body, address[1])
	}
	if f.request("GET", address[1], nil, nil).Code != http.StatusNotFound || !f.settings.Get().Media.Background.Video {
		t.Error("the URL of the removed logo does not return 404, or the background video was removed with the logo")
	}
}

// A stored file's size is in kilobytes below one megabyte, megabytes above.
func TestAppearancePageFileSizeUnits(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	header := []byte("\x1a\x45\xdf\xa3\x9fB\x82\x84webm")
	for size, want := range map[int]string{1<<20 - 1: ", 1,024 KB</p>", 1 << 20: ", 1.0 MB</p>"} {
		video := append(header[:len(header):len(header)], make([]byte, size-len(header))...)
		w := f.sendBackground(session, "media", "", video)
		if stored := f.settings.Get().Media.Background.Size; w.Code != http.StatusOK || stored != int64(size) || !strings.Contains(w.Body.String(), want) {
			t.Errorf("uploading a background video of %d bytes: status %d, stored size %d; want 200, the same size stored, and a page that contains %q", size, w.Code, stored, want)
		}
	}
}
