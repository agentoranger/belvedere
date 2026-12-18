package kiosk

import (
	"bytes"
	"fmt"
	"image"
	"image/png"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/media"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

func (f *fixture) get(path, token string) (int, string, http.Header) {
	f.t.Helper()
	w := f.request("GET", path, token, "", "")
	return w.Code, w.Body.String(), w.Header()
}

// A device that is not enrolled gets the enrollment page. The page carries
// the application's own branding (its logo and colors) and a line of text
// for a guest who sees it.
func TestUnenrolledDeviceGetsEnrollmentPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(1, "Jane Doe")
	for _, token := range []string{"", strings.Repeat("A", 52)} {
		code, body, header := f.get("/", token)
		if code != http.StatusOK || !strings.Contains(body, "<h1 id=\"enroll-title\">Enroll this tablet</h1>") || !strings.Contains(body, `name="code"`) {
			t.Errorf("GET / with the token %q: status %d, body %s, want 200 and the enrollment page with its code field", token, code, body)
		}
		if !strings.Contains(body, `<body class="door" `) || !strings.Contains(body, `<img class="belvedere" src="/static/`+version+`/belvedere-logo-light.svg"`) ||
			!strings.Contains(body, "Please ask your host or the front desk to sign you in.") {
			t.Errorf("the enrollment page lacks the application's colors (the class door), its logo or its text for a guest: %s", body)
		}
		if strings.Contains(body, "Jane") || strings.Contains(body, "confidential") {
			t.Errorf("the enrollment page contains a guest's name or the NDA text: %s", body)
		}
		// The page's only script manages the tablet's key, and the form sends
		// the public key along with the code.
		if strings.Count(body, "<script") != 1 || !strings.Contains(body, `<script type="module" src="/static/`+version+`/device.js"></script>`) ||
			!strings.Contains(body, ` data-challenge="`) || !strings.Contains(body, `<input type="hidden" name="key">`) {
			t.Errorf("the enrollment page lacks device.js as its only script, the challenge or the hidden key field: %s", body)
		}
		if strings.Contains(body, `http-equiv="refresh"`) {
			t.Error("the enrollment page has a meta refresh, which would erase a code that is being typed")
		}
		if header.Get("Set-Cookie") != "" {
			t.Errorf("an unenrolled device was given a cookie: %s", header.Get("Set-Cookie"))
		}
	}
	messages := map[string]string{
		"/?enroll=failed": "Invalid enrollment code",
		"/?enroll=wait":   "Too many attempts",
		"/?enroll=other":  "",
	}
	for path, want := range messages {
		_, body, _ := f.get(path, "")
		if want == "" && strings.Contains(body, `role="alert"`) || !strings.Contains(body, want) {
			t.Errorf("GET %s: the page lacks the expected message, or shows an alert where none is expected: %s", path, body)
		}
	}
	// Only one of these requests sent a cookie, an unknown one, and the log
	// marks that request. The other requests sent no cookie.
	if logs := f.logs.String(); strings.Count(logs, `"cookie":"unknown"`) != 1 || !regexp.MustCompile(`"route":"GET /\{\$\}","status":200,"duration":[0-9]+,"cookie":"unknown"`).MatchString(logs) {
		t.Errorf("the log does not mark exactly one request, a GET / with status 200, with \"cookie\":\"unknown\": %s", logs)
	}
}

func TestKioskWithoutNDAGetsAttentionPage(t *testing.T) {
	t.Parallel()
	f := setupWithout(t)
	code, body, _ := f.get("/", f.token)
	if code != http.StatusOK || !strings.Contains(body, "This kiosk needs attention") || strings.Contains(body, `name="code"`) {
		t.Errorf("GET / without an NDA text: status %d, body %s, want 200 and the attention page without a code field", code, body)
	}
	if !strings.Contains(body, `http-equiv="refresh"`) {
		t.Error("the attention page has no meta refresh to check again for an NDA text")
	}
	if strings.Contains(body, "<script") || strings.Contains(body, "data-challenge") {
		t.Error("the attention page of an enrolled kiosk contains a script or a key challenge")
	}
	// A guest may see this page, so it carries the organization's branding
	// and none of the application's.
	if strings.Contains(body, "belvedere-logo") || strings.Contains(body, `class="door"`) {
		t.Errorf("the attention page shows the application's logo or colors: %s", body)
	}
	// The API rejects a check-in while there is no NDA text to agree to.
	if w := f.send("PUT", "/api/visits/"+id(1), f.token, f.visitBody("Jane Doe")); w.Code != http.StatusConflict {
		t.Errorf("check-in without an NDA text: status %d, body %s, want 409", w.Code, w.Body)
	}
}

func TestKioskPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if _, err := f.store.PublishNDA(t.Context(), "First paragraph.\n\nSecond <script>alert(1)</script> paragraph.\r\n\r\nThird.", "admin@example.com", f.now); err != nil {
		t.Fatal(err)
	}
	// The page suggests only this site's names, escaped as plain text.
	if err := f.store.SetSitePeople(t.Context(), "NYC", people([]string{"Grace Hopper", `Robert"><script>alert(1)</script>`})); err != nil {
		t.Fatal(err)
	}
	if err := f.store.SetSitePeople(t.Context(), "PIT", people([]string{"Other Site"})); err != nil {
		t.Fatal(err)
	}
	code, body, header := f.get("/", f.token)
	if code != http.StatusOK {
		t.Fatalf("GET / as an enrolled kiosk: status %d, body %s, want 200", code, body)
	}
	for _, want := range []string{
		`data-version="v1.2.3-abc1234"`,
		`data-nda="2"`,
		`href="/look/` + f.settings.Get().Look + `/kiosk.css"`,
		`data-look="` + f.settings.Get().Look + `"`,
		`src="/static/v1.2.3-abc1234/kiosk.js"`,
		"<p>First paragraph.</p>",
		"<p>Second &lt;script&gt;alert(1)&lt;/script&gt; paragraph.</p>",
		"<p>Third.</p>",
		"<footer>NYC</footer>",
		`<input name="host" list="hosts" required`,
		`<datalist id="hosts"><option value="Grace Hopper"><option value="Robert&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"></datalist>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	for _, id := range []string{"welcome", "about", "expected", "agreement", "checkout", "done"} {
		if !strings.Contains(body, `<section id="`+id+`"`) {
			t.Errorf("the page lacks the %s screen", id)
		}
	}
	if strings.Contains(body, "Other Site") {
		t.Error("the page suggests another site's names")
	}
	// Every screen except the first starts hidden and inert.
	if n := strings.Count(body, " hidden inert>"); n != 5 {
		t.Errorf("%d screens start hidden and inert, want 5", n)
	}
	if header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(header.Get("Content-Type"), "text/html") {
		t.Errorf("response headers: %v, want Cache-Control no-store and a text/html Content-Type", header)
	}

	// The cookie is set again with its full lifetime, so that a tablet in
	// use never loses its enrollment.
	cookie := header.Get("Set-Cookie")
	for _, want := range []string{"__Host-kiosk=" + f.token, "Max-Age=34560000", "Secure", "HttpOnly", "SameSite=Lax", "Path=/"} {
		if !strings.Contains(cookie, want) {
			t.Errorf("the cookie %q lacks %s", cookie, want)
		}
	}
}

// The content security policy allows no inline content, and the pages need
// none: no script without a src, no style element or attribute, and no
// event handler attribute.
func TestPagesHaveNoInlineContent(t *testing.T) {
	t.Parallel()
	f := setup(t)
	_, kiosk, _ := f.get("/", f.token)
	_, enrolling, _ := f.get("/", "")
	without := setupWithout(t)
	_, attention, _ := without.get("/", without.token)
	inline := []*regexp.Regexp{
		regexp.MustCompile(`<script(?:[^>]*)>[^<]`),
		regexp.MustCompile(`<script>`),
		regexp.MustCompile(`<style`),
		regexp.MustCompile(`\sstyle=`),
		regexp.MustCompile(`\son[a-z]+=`),
		regexp.MustCompile(`(?:src|href)="(?:https?:)?//`),
	}
	for name, body := range map[string]string{"the kiosk page": kiosk, "the enrollment page": enrolling, "the attention page": attention} {
		for _, pattern := range inline {
			if found := pattern.FindString(body); found != "" {
				t.Errorf("%s contains %q, which the content security policy does not allow", name, found)
			}
		}
	}
}

// This test checks the performance budgets that need no browser. A page
// load takes three requests: the document, one stylesheet and one module.
// The icon is a fourth request that the browser makes once, for whichever
// of the icon's two versions suits the device. With the maximum number of
// suggested names, the total is under 100 KB before compression. The
// budget for the scripts' line counts is checked in the web package, where
// both scripts are.
func TestKioskPageSizeBudget(t *testing.T) {
	t.Parallel()
	f := setup(t)
	// A thousand names, each as long as names in a directory get.
	var names []string
	for i := range store.MaxSuggested {
		names = append(names, fmt.Sprintf("Maximiliana Featherstonehaugh %04d", i))
	}
	if err := f.store.SetSitePeople(t.Context(), "NYC", people(names)); err != nil {
		t.Fatal(err)
	}
	_, page, _ := f.get("/", f.token)
	if n := strings.Count(page, "<option value="); n != store.MaxSuggested {
		t.Fatalf("the page suggests %d names, want store.MaxSuggested", n)
	}
	total := len(page)
	loads := regexp.MustCompile(`(?:src|href)="(/(?:static|look)/[^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(loads) != 4 {
		t.Fatalf("the page loads %d files, want 4: the two versions of the icon, one stylesheet and one module", len(loads))
	}
	for _, load := range loads {
		code, body, header := f.get(load[1], "")
		if code != http.StatusOK || header.Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Errorf("GET %s: status %d, Cache-Control %s, want 200 and \"public, max-age=31536000, immutable\"", load[1], code, header.Get("Cache-Control"))
		}
		total += len(body)
	}
	if total > 100<<10 {
		t.Errorf("the first load of the kiosk page is %d bytes, over the budget of 102400 (100 KB)", total)
	}
}

// The first screen shows the logo, welcome message and background uploaded
// by an Administrator. Without them, the page has neither the elements nor
// space reserved for them.
func TestWelcomeScreenShowsUploadedBranding(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	_, body, _ := f.get("/", f.token)
	if !strings.Contains(body, `<h1 id="welcome-title" tabindex="-1">Welcome</h1>`) || !strings.Contains(body, "<body data-version=") ||
		!strings.Contains(body, `<h1 id="agreement-title" tabindex="-1">Our confidentiality agreement</h1>`) {
		t.Errorf("the kiosk page of a new installation lacks the default Welcome title, the plain body element or the default agreement title: %s", body)
	}
	for _, none := range []string{`<p class="lead">`, "backdrop", "backed", "<img", "<video", "/media/"} {
		if strings.Contains(body, none) {
			t.Errorf("the page contains %s although nothing was uploaded", none)
		}
	}

	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	library, err := media.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.settings.UseMedia(ctx, library); err != nil {
		t.Fatal(err)
	}
	const logo = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><rect width="10" height="10"/></svg>`
	var photo bytes.Buffer
	if err := png.Encode(&photo, image.NewGray(image.Rect(0, 0, 4, 4))); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.SaveGeneral(ctx, "Example & Sons", "", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.SaveWelcome(ctx, "Good to see <you>."); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.SaveHeading(ctx, "Site & safety rules"); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.PutMedia(ctx, media.Logo, strings.NewReader(logo)); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.PutMedia(ctx, media.Background, &photo); err != nil {
		t.Fatal(err)
	}
	now := f.settings.Get().Media
	_, body, _ = f.get("/", f.token)
	for _, want := range []string{
		`<body class="backed" data-version=`,
		`<img class="backdrop" src="` + now.Background.URL() + `" alt="">`,
		`<h1 id="welcome-title" tabindex="-1"><picture><img class="logo" src="` + now.Logo.URL() + `" alt="Welcome to Example &amp; Sons"></picture></h1>`,
		`<p class="lead">Good to see &lt;you&gt;.</p>`,
		`<h1 id="agreement-title" tabindex="-1">Site &amp; safety rules</h1>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}

	// A second logo is for dark mode. A look that follows the device's mode
	// leaves the choice to the device, and a look that is always dark shows
	// only the dark logo. A video plays muted and inline.
	if err := f.settings.PutMedia(ctx, media.LogoDark, strings.NewReader(strings.Replace(logo, "<rect", `<rect fill="#FFF"`, 1))); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.PutMedia(ctx, media.Background, bytes.NewReader(append([]byte("\x1a\x45\xdf\xa3\x9fB\x82\x84webm"), make([]byte, 32)...))); err != nil {
		t.Fatal(err)
	}
	if err := f.settings.SaveMode(ctx, web.ModeAuto); err != nil {
		t.Fatal(err)
	}
	now = f.settings.Get().Media
	_, body, _ = f.get("/", f.token)
	for _, want := range []string{
		`<picture><source srcset="` + now.LogoDark.URL() + `" media="(prefers-color-scheme: dark)"><img class="logo" src="` + now.Logo.URL() + `"`,
		`<video class="backdrop" src="` + now.Background.URL() + `" autoplay muted loop playsinline `,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	// A background color draws the screens as cards, as a file does, but
	// adds no element of its own. With no background, the page returns to
	// its original form.
	if err := f.settings.SaveBackground(ctx, settings.BackgroundColor, "#224466"); err != nil {
		t.Fatal(err)
	}
	if _, body, _ = f.get("/", f.token); !strings.Contains(body, `<body class="backed" data-version=`) || strings.Contains(body, "backdrop") {
		t.Error("with a background color: the body lacks the class backed, or the page still has a backdrop element")
	}
	if _, sheet, _ := f.get("/look/"+f.settings.Get().Look+"/kiosk.css", ""); !strings.Contains(sheet, ":root{--backdrop:#224466}") {
		t.Error("the stylesheet lacks the background color (--backdrop:#224466)")
	}
	if err := f.settings.SaveBackground(ctx, settings.BackgroundNone, ""); err != nil {
		t.Fatal(err)
	}
	if _, body, _ = f.get("/", f.token); strings.Contains(body, "backed") || strings.Contains(body, "backdrop") {
		t.Error("with no background: the page still has the class backed or a backdrop element")
	}
	if err := f.settings.SaveMode(ctx, web.ModeDark); err != nil {
		t.Fatal(err)
	}
	_, body, _ = f.get("/", f.token)
	if !strings.Contains(body, `<picture><img class="logo" src="`+now.LogoDark.URL()+`"`) || strings.Contains(body, now.Logo.URL()) {
		t.Error("in dark mode the page does not show only the dark logo")
	}
}
