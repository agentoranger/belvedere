package web

import (
	"encoding/json"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// Every icon in the library's manifest can be written into a page, and no
// icon contains anything the content security policy would block.
func TestEveryManifestIconIsValid(t *testing.T) {
	t.Parallel()
	list, err := os.ReadFile("icons/manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	var listed []struct{ Name, Symbol string }
	if err := json.Unmarshal(list, &listed); err != nil {
		t.Fatal(err)
	}
	drawn, err := icons()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 144 || len(drawn) != len(listed) {
		t.Fatalf("the manifest lists %d icons and the sprite contains %d, want 144 in both", len(listed), len(drawn))
	}
	for _, entry := range listed {
		icon, err := Icon(entry.Name)
		if err != nil || entry.Symbol != "desk-"+entry.Name {
			t.Errorf("icon %s (symbol %s): Icon returned the error %v, or the symbol is not desk- followed by the name", entry.Name, entry.Symbol, err)
			continue
		}
		drawing := string(icon)
		if strings.Contains(drawing, "style=") || strings.Contains(drawing, "<script") || strings.Contains(drawing, "href") {
			t.Errorf("icon %s contains a style attribute, a script or an href: %s", entry.Name, drawing)
		}
		if !strings.Contains(drawing, "var(--desk-ink, #122B49)") || !strings.HasSuffix(drawing, "</g></svg>") {
			t.Errorf("icon %s does not use var(--desk-ink, #122B49), or does not end with </g></svg>: %s", entry.Name, drawing)
		}
	}
	if _, err := Icon("no-such-icon"); err == nil {
		t.Error("Icon returned no error for a name that is not in the library")
	}
}

// Every icon a template names exists in the library. A missing name would
// make the page that uses it fail for the first person who opens it.
func TestTemplateIconsExist(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("files that match templates/*.html: %v, error %v, want at least one", pages, err)
	}
	named := regexp.MustCompile(`\{\{icon "([^"]+)"\}\}`)
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range named.FindAllStringSubmatch(string(text), -1) {
			if _, err := Icon(found[1]); err != nil {
				t.Errorf("%s names an icon that the library does not have: %v", page, err)
			}
		}
	}
}

// Only the layout shows the result of an action, once for every staff page.
// A page that printed its own notice would be a second way of doing it.
func TestOnlyLayoutShowsActionResult(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least one", pages, err)
	}
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		layout := page == "templates/admin_layout.html"
		for _, notice := range []string{`<p class="problem" role="alert">{{.Problem}}</p>`, `<p class="ok" role="status">{{.Done}}</p>`} {
			if strings.Contains(string(text), notice) != layout {
				t.Errorf("%s: the notice %s must be in the layout and in no other template", page, notice)
			}
		}
	}
}

// Each page's script is one module with a size budget: the kiosk page's,
// the staff pages', and the script of the enrollment page, which manages
// the tablet's key. The budget counts lines of code. Comment lines and
// blank lines do not count, so that explaining the code never competes
// with writing it. No line may be wider than 100 characters, so that the
// budget cannot be met by packing lines. A script that outgrows its budget
// is a sign of a design problem; the fix is not a higher number.
func TestScriptLineBudgets(t *testing.T) {
	t.Parallel()
	for name, budget := range map[string]int{"kiosk.js": 320, "admin.js": 110, "device.js": 50} {
		text, err := Files.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		code := 0
		for i, line := range strings.Split(string(text), "\n") {
			if len(line) > 100 {
				t.Errorf("%s line %d is %d characters wide, over the limit of 100", name, i+1, len(line))
			}
			if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "//") {
				code++
			}
		}
		if code > budget {
			t.Errorf("%s has %d lines of code, over its budget of %d", name, code, budget)
		}
		// The count treats only a line that starts with two slashes as a
		// comment.
		if strings.Contains(string(text), "/*") {
			t.Errorf("%s contains a block comment, which the line budget would count as code", name)
		}
		// A module loads nothing from anywhere except the service itself.
		for _, banned := range []string{"import(", "https://", "http://", "eval(", "innerHTML", "document.write"} {
			if strings.Contains(string(text), banned) {
				t.Errorf("%s contains the forbidden construct %q", name, banned)
			}
		}
	}
}

// The application's own SVG drawings contain only shapes, and nothing a
// page's content security policy would block. The sign-in page's picture
// paints its background beyond its own edges. That is why the stylesheet
// sets no color for the half of the page the picture is in, and leaves the
// browser to center it.
func TestSVGDrawingsContainOnlyShapes(t *testing.T) {
	t.Parallel()
	drawings, err := fs.Glob(Files, "static/*.svg")
	if err != nil || len(drawings) != 5 {
		t.Fatalf("files that match static/*.svg: %v, error %v, want 5 files", drawings, err)
	}
	for _, name := range drawings {
		text, err := Files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, refused := range []string{"<script", "href", "<image", "<text", "<style", "style=", "<foreignObject", "@import", "data:"} {
			if strings.Contains(string(text), refused) {
				t.Errorf("%s contains %q, which an SVG drawing of the application must not contain", name, refused)
			}
		}
	}
	picture, err := Files.ReadFile("static/bridge-panel.svg")
	if err != nil {
		t.Fatal(err)
	}
	ground := regexp.MustCompile(`<rect\s+x="-4000"\s+y="-4000"\s+width="8640"\s+height="8840"\s+rx="0"\s+fill="#10283C"`)
	if strings.Contains(string(picture), "preserveAspectRatio") || !ground.Match(picture) {
		t.Error("static/bridge-panel.svg sets preserveAspectRatio, or lacks the background rectangle that extends beyond its edges")
	}
}

// The stylesheets are written for current browsers, without vendor
// prefixes, except for the one the design names: the tablet's tap
// highlight, which no standard property removes.
func TestStylesheetsHaveNoVendorPrefixes(t *testing.T) {
	t.Parallel()
	prefixed := regexp.MustCompile(`-(?:webkit|moz|ms|o|apple)-[a-z-]+`)
	for name, allowed := range map[string][]string{"admin.css": nil, "kiosk.css": {"-webkit-tap-highlight-color"}} {
		text, err := Files.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if found := prefixed.FindAllString(string(text), -1); !slices.Equal(found, allowed) {
			t.Errorf("%s contains the vendor-prefixed names %q, want exactly %q", name, found, allowed)
		}
	}
}

// A browser ignores autocomplete="off" on a password field and fills in the
// sign-in it saved for the site, which on a staff page is the staff member's
// own. A field for another system's password (the mail server's, the
// directory's, a certificate file's) would then be saved with it. Every
// password field therefore says which password it takes: the user's current
// one, or a new one, which a browser does not fill in.
func TestPasswordFieldsSayWhichPasswordTheyTake(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("files that match templates/*.html: %v, error %v, want at least one", pages, err)
	}
	field := regexp.MustCompile(`<input type="password"[^>]*>`)
	found := 0
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, input := range field.FindAllString(string(text), -1) {
			found++
			if !strings.Contains(input, `autocomplete="current-password"`) && !strings.Contains(input, `autocomplete="new-password"`) {
				t.Errorf("%s: the password field %s has neither autocomplete=\"current-password\" nor autocomplete=\"new-password\"", page, input)
			}
		}
	}
	if found < 10 {
		t.Errorf("found %d password fields in the templates, want at least 10: the test no longer recognizes them", found)
	}
}

// Every page that configures or maintains something opens with one sentence
// that says what it is for, short enough for one line across the page. The
// pages named here are the ones that configure nothing: the sign-in pages,
// the Dashboard, the two pages of visits, and the user's own account.
func TestConfigurationPagesOpenWithOneLine(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	without := []string{"layout", "login", "message", "home", "visits", "record", "account"}
	opening := regexp.MustCompile(`^\{\{define "content"\}\}\n<p class="lead">([^<\n]+)</p>\n`)
	for _, page := range pages {
		name := strings.TrimSuffix(strings.TrimPrefix(page, "templates/admin_"), ".html")
		if slices.Contains(without, name) {
			continue
		}
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		lead := opening.FindSubmatch(text)
		if lead == nil {
			t.Errorf("%s does not open with a <p class=\"lead\"> on the line after {{define \"content\"}}", page)
			continue
		}
		if length := len(lead[1]); length > 135 {
			t.Errorf("%s: the opening line has %d characters, want at most 135, which is one line across the page: %s", page, length, lead[1])
		}
	}
}

// A label is the name of its field alone. A limit belongs in the help text
// below the field, where a long one does not wrap the label, and a field
// that may be left empty says (optional), not when it is required.
func TestLabelsCarryNoLimit(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	label := regexp.MustCompile(`<label[^>]*>([^<]*)`)
	limit := regexp.MustCompile(`(?i)minimum|maximum|at least|at most|if required|[0-9]\s*(-|to)\s*[0-9]|%`)
	found := 0
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range label.FindAllSubmatch(text, -1) {
			found++
			if name := strings.TrimSpace(string(match[1])); limit.MatchString(name) {
				t.Errorf("%s: the label %q states a limit or a condition, want the field's name alone, with (optional) if it may be empty", page, name)
			}
		}
	}
	if found < 100 {
		t.Errorf("found %d labels in the staff templates, want at least 100: the test no longer recognizes them", found)
	}
}

// The computer the service runs on is the server on every page. What kind
// of computer it is, a container, is the setup script's business.
func TestPagesCallTheServerTheServer(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/*.html: %v, error %v, want at least 20", pages, err)
	}
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(text)), "container") {
			t.Errorf("%s says \"container\", want \"server\", the one name the pages have for the computer", page)
		}
	}
}

// A placeholder is an example of what to type, the same for every reader.
// What the server knows, such as that a password is saved, is a note under
// the field, which is drawn at full contrast and stays when the field has
// the keyboard.
func TestNoPlaceholderDependsOnThePageData(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/*.html: %v, error %v, want at least 20", pages, err)
	}
	conditional := regexp.MustCompile(`\{\{(if|with)[^}]*\}\}\s*placeholder="[^"]*"`)
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range conditional.FindAllString(string(text), -1) {
			t.Errorf("%s: the placeholder in %s is shown only for some data, want a note under the field instead", page, found)
		}
	}
}

// Where a page explains two or more of its buttons by name, the
// explanations are a table with the name on the left, as on every other
// page, and not one paragraph per button that starts with the button's text.
func TestButtonsAreExplainedInATableAndNotInParagraphs(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	button := regexp.MustCompile(`<span>([^<{]+)</span></(?:button|a)>`)
	buttons := 0
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		var explained []string
		for _, match := range button.FindAllSubmatch(text, -1) {
			buttons++
			name := string(match[1])
			sentence := regexp.MustCompile(`<p(?: class="note")?>` + regexp.QuoteMeta(name) + ` [a-z]`)
			if sentence.Match(text) && !slices.Contains(explained, name) {
				explained = append(explained, name)
			}
		}
		if len(explained) > 1 {
			t.Errorf("%s explains the buttons %q in a paragraph each, want one table (dl) with each button's name as the term", page, explained)
		}
	}
	if buttons < 40 {
		t.Errorf("found %d buttons with a text in the staff templates, want at least 40: the test no longer recognizes them", buttons)
	}
}

// An Administrator without a site reads "No sites configured" once, in the
// notice the layout shows on every page, with the link Add site. A card of
// a page says only what that card lacks, and names the link the same way.
func TestCardsDoNotRepeatTheNoticeAboutMissingSites(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, repeated := range []string{"No sites configured", ">Add a site</a>"} {
			if strings.Contains(string(text), repeated) {
				t.Errorf("%s contains %q, which the layout's notice already says, with the link Add site", page, repeated)
			}
		}
	}
}

// A card's own button has an icon before its text. The buttons without one
// are those of a table row, which name their row in an aria-label, the
// three mode buttons, and the two of the layout's confirmation dialog.
func TestButtonsOfACardHaveAnIcon(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	bare := regexp.MustCompile(`<button[^>]*>[^{<\s][^<]*</button>`)
	for _, page := range pages {
		if page == "templates/admin_layout.html" {
			continue
		}
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, button := range bare.FindAllString(string(text), -1) {
			if !strings.Contains(button, "aria-label=") && !strings.Contains(button, `name="mode"`) {
				t.Errorf("%s: the button %s has no icon, want {{icon \"...\"}} and its text in a span, as the other buttons of a card have", page, button)
			}
		}
	}
}

// Every field for a port number takes digits, five at most, and is not
// filled in by the browser.
func TestPortFieldsHaveTheSameAttributes(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	field := regexp.MustCompile(`<input name="[a-z_]*port"[^>]*>`)
	found := 0
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, input := range field.FindAllString(string(text), -1) {
			found++
			for _, want := range []string{`inputmode="numeric"`, `maxlength="5"`, `autocomplete="off"`} {
				if !strings.Contains(input, want) {
					t.Errorf("%s: the port field %s lacks %s, which the other port fields have", page, input, want)
				}
			}
		}
	}
	if found < 4 {
		t.Errorf("found %d port fields in the staff templates, want at least 4: the test no longer recognizes them", found)
	}
}

// A row of buttons is built one way: the class actions, or save for the
// Save bar of a form with several cards, which has the same layout. A row
// of labeled fields with its button is the class filters, and a single
// button is a child of its form. No paragraph without a class holds a
// button, where the space between two buttons would be a blank.
func TestRowsOfButtonsAreBuiltOneWay(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	bar := regexp.MustCompile(`class="save [^"]*"|class="[^"]* save"`)
	bare := regexp.MustCompile(`<p>\s*(<button|<a class="button")[^>]*>`)
	fields := regexp.MustCompile(`(?s)<(form|div)[^>]* class="filters">.*?</(form|div)>`)
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range bar.FindAllString(string(text), -1) {
			t.Errorf("%s: the Save bar has %s, want class=\"save\" alone, which is laid out as a row of buttons", page, found)
		}
		for _, found := range bare.FindAllString(string(text), -1) {
			t.Errorf("%s: a paragraph without a class holds %s, want class=\"actions\" for a row, or the button as a child of its form", page, found)
		}
		for _, found := range fields.FindAllString(string(text), -1) {
			if !strings.Contains(found, "<label") {
				t.Errorf("%s: a row of the class filters has no labeled field, want the class actions for a row of buttons: %s", page, found)
			}
		}
	}
	sheet, err := Files.ReadFile("static/admin.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sheet), "\n.actions,\n.save {\n") {
		t.Error("static/admin.css does not lay out .actions and .save in one rule, so a Save bar and a row of buttons can differ")
	}
}

// A declaration is one property of a stylesheet with its value, and the
// selectors of the rules it lies in, outermost first.
type declaration struct {
	within, property, value string
}

// declarations reads a stylesheet as its declarations, so that a rule about
// a property can also say where the property may appear.
func declarations(t *testing.T, name string) []declaration {
	t.Helper()
	raw, err := Files.ReadFile("static/" + name)
	if err != nil {
		t.Fatal(err)
	}
	sheet := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(raw), "")
	var (
		found  []declaration
		within []string
		start  int
	)
	for i, char := range sheet {
		if char != '{' && char != '}' && char != ';' {
			continue
		}
		text := strings.Join(strings.Fields(sheet[start:i]), " ")
		start = i + 1
		if char == '{' {
			within = append(within, text)
			continue
		}
		if property, value, ok := strings.Cut(text, ":"); ok {
			found = append(found, declaration{strings.Join(within, " | "), strings.TrimSpace(property), strings.TrimSpace(value)})
		}
		if char == '}' {
			within = within[:len(within)-1]
		}
	}
	if len(found) < 100 {
		t.Fatalf("found %d declarations in static/%s, want at least 100: the test no longer reads the stylesheet", len(found), name)
	}
	return found
}

// Nothing a person reads is dimmed: text drawn at part of its opacity falls
// under the contrast the theme mixes its colors for. Opacity marks only what
// cannot be used: a disabled control, and the buttons of a form whose
// request is under way. A value of 1 dims nothing.
func TestStylesheetsDimOnlyWhatCannotBeUsed(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"admin.css", "kiosk.css"} {
		dimmed := 0
		for _, d := range declarations(t, name) {
			if d.property != "opacity" || d.value == "1" {
				continue
			}
			dimmed++
			if !strings.Contains(d.within, ":disabled") && !strings.Contains(d.within, "[aria-busy]") && !strings.Contains(d.within, "[inert]") {
				t.Errorf("static/%s sets opacity: %s in %s, want it only on a disabled control or a form whose request is under way", name, d.value, d.within)
			}
		}
		if dimmed == 0 {
			t.Errorf("static/%s dims nothing, want at least its disabled buttons: the test no longer finds the property", name)
		}
	}
}

// A field on a staff page shows where it is without the pointer on it: its
// border at rest is the edge color, which the theme mixes to a contrast of
// 3 against the card around the field and against the field's own fill.
func TestStaffFieldsHaveAnEdge(t *testing.T) {
	t.Parallel()
	for _, d := range declarations(t, "admin.css") {
		if d.within == "input, select, textarea" && d.property == "border" && strings.Contains(d.value, "var(--edge)") {
			return
		}
	}
	t.Error("static/admin.css: the rule for input, select and textarea does not draw their border in var(--edge)")
}

// A card's title is a heading, also where the card opens and closes: the
// summary of such a card holds the heading, so the title looks and is
// announced like every other card's.
func TestACardThatOpensHasAHeading(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	summary := regexp.MustCompile(`<summary>[^\n]*`)
	found := 0
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range summary.FindAllString(string(text), -1) {
			found++
			if !strings.HasPrefix(line, "<summary><h2>") {
				t.Errorf("%s: the summary %s does not start with an h2, want the card's title as a heading", page, line)
			}
		}
	}
	if found == 0 {
		t.Error("found no summary in the staff templates, want at least one: the test no longer recognizes them")
	}
}

// A set of radio buttons is one question, and its fieldset's legend is what
// names the question to a screen reader: without it a button is announced
// as "1 of 2" of nothing. Every radio button of a staff page is therefore
// inside a fieldset.
func TestRadioButtonsAreInAFieldset(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	part := regexp.MustCompile(`<fieldset|</fieldset>|<input type="radio" name="([a-z_]+)"`)
	found := 0
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		open := 0
		for _, match := range part.FindAllSubmatch(text, -1) {
			switch {
			case string(match[0]) == "<fieldset":
				open++
			case string(match[0]) == "</fieldset>":
				open--
			default:
				found++
				if open == 0 {
					t.Errorf("%s: the radio button %s is in no fieldset, want one whose legend names the choice", page, match[1])
				}
			}
		}
	}
	if found < 10 {
		t.Errorf("found %d radio buttons in the staff templates, want at least 10: the test no longer recognizes them", found)
	}
}

// The navigation comes before the page in every staff page, so the first
// thing the keyboard reaches is a link past it, to the page's own content.
func TestStaffLayoutStartsWithASkipLink(t *testing.T) {
	t.Parallel()
	layout, err := Files.ReadFile("templates/admin_layout.html")
	if err != nil {
		t.Fatal(err)
	}
	if text := string(layout); !strings.Contains(text, "{{if .User}}\n<a class=\"skip\" href=\"#main\">Skip to content</a>\n") || !strings.Contains(text, `<main id="main">`) {
		t.Error(`templates/admin_layout.html: the signed-in layout does not start with <a class="skip" href="#main">, or no <main id="main"> is its target`)
	}
}

// A list without rows says so in one line, a note in the list's card, on
// every page. A table row that spans the columns to say it would be a
// second way.
func TestAnEmptyListIsANoteAndNotATableRow(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(text), "colspan") {
			t.Errorf("%s has a table cell with colspan, want a <p class=\"note\"> in place of an empty table", page)
		}
	}
}

// TestAHintIsNamedByItsField: a note directly under a field's label is that
// field's hint. The stylesheet pulls it up to the field, and the field
// names it, so that a screen reader says the hint with the field.
func TestAHintIsNamedByItsField(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	note := regexp.MustCompile(`^\s*(?:\{\{if [^}]*\}\})?<p class="note"([^>]*)>([^<]*)`)
	found := 0
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(string(text), "</label>")
		for i, part := range parts[1:] {
			match := note.FindStringSubmatch(part)
			label := parts[i][max(strings.LastIndex(parts[i], "<label"), 0):]
			if match == nil || strings.HasPrefix(label, `<label class="choice"`) {
				continue
			}
			found++
			id := strings.TrimSuffix(strings.TrimPrefix(match[1], ` id="`), `"`)
			if !strings.HasSuffix(id, "-hint") || !strings.Contains(label, ` aria-describedby="`+id+`"`) {
				t.Errorf("%s: the note %q follows the label %q, want the note to have an id that ends in -hint and the field to name it in aria-describedby", page, match[2], label)
			}
		}
	}
	if found < 15 {
		t.Errorf("found %d notes directly under a label in the staff templates, want at least 15: the test no longer recognizes them", found)
	}
}

// The staff stylesheet has one scale of text sizes and weights, which its
// first rule defines. Every other rule takes a step of it and names no size
// or weight of its own: two sizes a fraction of a pixel apart, or a weight
// that only some fonts have, cannot come back one rule at a time. A media
// query states a width as a range, the one form the file uses.
func TestStaffStylesheetTakesSizesAndWeightsFromItsScale(t *testing.T) {
	t.Parallel()
	step := map[string]string{"font-size": "var(--text", "font-weight": "var(--weight-", "font": "var(--text"}
	steps, uses := 0, 0
	for _, d := range declarations(t, "admin.css") {
		if strings.Contains(d.within, "max-width") || strings.Contains(d.within, "min-width") {
			t.Errorf("static/admin.css has the media query %q, want a width written as a range, such as (width <= 56rem)", d.within)
		}
		if d.within == "html" {
			if strings.HasPrefix(d.property, "--text") || strings.HasPrefix(d.property, "--weight-") {
				steps++
			}
			continue
		}
		prefix, sized := step[d.property]
		if !sized || d.value == "inherit" {
			continue
		}
		uses++
		if !strings.HasPrefix(d.value, prefix) {
			t.Errorf("static/admin.css sets %s: %s in %s, want a step of the scale that the html rule defines", d.property, d.value, d.within)
		}
	}
	if steps < 9 || uses < 30 {
		t.Errorf("static/admin.css defines %d steps of text size and weight and uses them %d times, want at least 9 and 30: the test no longer reads the scale", steps, uses)
	}
}
