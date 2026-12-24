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

// Every icon a template names exists, or its page would fail when opened.
func TestTemplateIconsExist(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("files that match templates/*.html: %v, error %v, want at least one", pages, err)
	}
	named := regexp.MustCompile(`\{\{icon "([^"]+)"\}\}`)
	for _, page := range pages {
		text, err := files.ReadFile(page)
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

// The tablet's keyboard is the right one for each field, and its browser
// keeps nothing a guest typed (DESIGN, "inputs set").
func TestTabletInputsSetTheirKeyboardAndKeepNothing(t *testing.T) {
	t.Parallel()
	input := regexp.MustCompile(`<input [^>]*>`)
	for _, page := range []string{"templates/kiosk.html", "templates/enroll.html"} {
		text, err := files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		fields := 0
		for _, field := range input.FindAllString(string(text), -1) {
			if strings.Contains(field, `type="hidden"`) || strings.Contains(field, `type="radio"`) {
				continue
			}
			fields++
			for _, attribute := range []string{` inputmode="`, ` autocapitalize="`, ` enterkeyhint="`, ` autocomplete="off"`} {
				if !strings.Contains(field, attribute) {
					t.Errorf("%s: the field %s lacks%s", page, field, strings.TrimSuffix(attribute, `"`))
				}
			}
		}
		if fields == 0 {
			t.Errorf("%s: no field found, so none was checked", page)
		}
	}
}

// Only the layout shows the result of an action, for every staff page.
func TestOnlyLayoutShowsActionResult(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least one", pages, err)
	}
	for _, page := range pages {
		text, err := files.ReadFile(page)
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

// Each page's script is one module with a budget of lines of code; comment
// and blank lines do not count. No line may be wider than 100 characters, so
// packing cannot meet it. Outgrowing a budget is a design problem; the fix is
// not a higher number.
func TestScriptLineBudgets(t *testing.T) {
	t.Parallel()
	for name, budget := range map[string]int{"kiosk.js": 320, "admin.js": 110, "device.js": 50} {
		text, err := files.ReadFile("static/" + name)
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
		// Only a line starting with // counts as a comment.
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

// The application's SVG drawings contain only shapes, nothing the content
// security policy would block. The sign-in picture paints its background
// past its edges, so the stylesheet sets no color for its half of the page.
func TestSVGDrawingsContainOnlyShapes(t *testing.T) {
	t.Parallel()
	drawings, err := fs.Glob(files, "static/*.svg")
	if err != nil || len(drawings) != 5 {
		t.Fatalf("files that match static/*.svg: %v, error %v, want 5 files", drawings, err)
	}
	for _, name := range drawings {
		text, err := files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, refused := range []string{"<script", "href", "<image", "<text", "<style", "style=", "<foreignObject", "@import", "data:"} {
			if strings.Contains(string(text), refused) {
				t.Errorf("%s contains %q, which an SVG drawing of the application must not contain", name, refused)
			}
		}
	}
	picture, err := files.ReadFile("static/bridge-panel.svg")
	if err != nil {
		t.Fatal(err)
	}
	ground := regexp.MustCompile(`<rect\s+x="-4000"\s+y="-4000"\s+width="8640"\s+height="8840"\s+rx="0"\s+fill="#10283C"`)
	if strings.Contains(string(picture), "preserveAspectRatio") || !ground.Match(picture) {
		t.Error("static/bridge-panel.svg sets preserveAspectRatio, or lacks the background rectangle that extends beyond its edges")
	}
}

// No vendor prefixes, except the tap highlight, which no standard property
// removes.
func TestStylesheetsHaveNoVendorPrefixes(t *testing.T) {
	t.Parallel()
	prefixed := regexp.MustCompile(`-(?:webkit|moz|ms|o|apple)-[a-z-]+`)
	for name, allowed := range map[string][]string{"admin.css": nil, "kiosk.css": {"-webkit-tap-highlight-color"}} {
		text, err := files.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if found := prefixed.FindAllString(string(text), -1); !slices.Equal(found, allowed) {
			t.Errorf("%s contains the vendor-prefixed names %q, want exactly %q", name, found, allowed)
		}
	}
}

// A browser ignores autocomplete="off" on a password field and fills in the
// staff member's own, which would then be saved as another system's. Every
// password field says current-password or new-password (never filled in).
func TestPasswordFieldsSayWhichPasswordTheyTake(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("files that match templates/*.html: %v, error %v, want at least one", pages, err)
	}
	field := regexp.MustCompile(`<input type="password"[^>]*>`)
	found := 0
	for _, page := range pages {
		text, err := files.ReadFile(page)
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

// Every page that configures something opens with a one-line sentence on what
// it is for. The pages named here configure nothing.
func TestConfigurationPagesOpenWithOneLine(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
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
		text, err := files.ReadFile(page)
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

// A label is its field's name alone: a limit goes in the help text, and an
// optional field says (optional), never a required one.
func TestLabelsCarryNoLimit(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	label := regexp.MustCompile(`<label[^>]*>([^<]*)`)
	limit := regexp.MustCompile(`(?i)minimum|maximum|at least|at most|if required|[0-9]\s*(-|to)\s*[0-9]|%`)
	found := 0
	for _, page := range pages {
		text, err := files.ReadFile(page)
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

// Every page calls the computer the service runs on the server, not a
// container.
func TestPagesCallTheServerTheServer(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/*.html: %v, error %v, want at least 20", pages, err)
	}
	for _, page := range pages {
		text, err := files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(text)), "container") {
			t.Errorf("%s says \"container\", want \"server\", the one name the pages have for the computer", page)
		}
	}
}

// A placeholder is a fixed example. What the server knows (a password is
// saved) is a note under the field, at full contrast and still there when
// the field has focus.
func TestNoPlaceholderDependsOnThePageData(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/*.html: %v, error %v, want at least 20", pages, err)
	}
	conditional := regexp.MustCompile(`\{\{(if|with)[^}]*\}\}\s*placeholder="[^"]*"|placeholder="[^"]*\{\{[^"]*"`)
	for _, page := range pages {
		text, err := files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range conditional.FindAllString(string(text), -1) {
			t.Errorf("%s: the placeholder in %s depends on the page's data, want a fixed example and a note under the field instead", page, found)
		}
	}
}

// Two or more buttons explained by name are a table, name on the left, not
// a paragraph per button.
func TestButtonsAreExplainedInATableAndNotInParagraphs(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	button := regexp.MustCompile(`<span>([^<{]+)</span></(?:button|a)>`)
	buttons := 0
	for _, page := range pages {
		text, err := files.ReadFile(page)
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

// "No sites configured" appears once, in the layout's notice with the link
// Add site. A card says only what it lacks, naming the link the same way.
func TestCardsDoNotRepeatTheNoticeAboutMissingSites(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	for _, page := range pages {
		text, err := files.ReadFile(page)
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

// A card's own button has an icon before its text. Exempt: a table row's
// (named by aria-label), the three mode buttons, and the confirmation
// dialog's two.
func TestButtonsOfACardHaveAnIcon(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	bare := regexp.MustCompile(`<button[^>]*>[^{<\s][^<]*</button>`)
	for _, page := range pages {
		if page == "templates/admin_layout.html" {
			continue
		}
		text, err := files.ReadFile(page)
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
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	field := regexp.MustCompile(`<input name="[a-z_]*port"[^>]*>`)
	found := 0
	for _, page := range pages {
		text, err := files.ReadFile(page)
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

// A row of buttons is class actions (or save, the multi-card Save bar); a row
// of fields with a button is filters; a single button is its form's child.
// No classless paragraph holds a button.
func TestRowsOfButtonsAreBuiltOneWay(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	bar := regexp.MustCompile(`class="save [^"]*"|class="[^"]* save"`)
	bare := regexp.MustCompile(`<p>\s*(<button|<a class="button")[^>]*>`)
	fields := regexp.MustCompile(`(?s)<(form|div)[^>]* class="filters">.*?</(form|div)>`)
	for _, page := range pages {
		text, err := files.ReadFile(page)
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
	sheet, err := files.ReadFile("static/admin.css")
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

// declarations reads a stylesheet's declarations, with where each appears.
func declarations(t *testing.T, name string) []declaration {
	t.Helper()
	raw, err := files.ReadFile("static/" + name)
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

// Opacity would drop text under the theme's contrast, so it marks only what
// cannot be used: a disabled control, a pending form's buttons. 1 is fine.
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

// A staff field's border at rest is the edge color, contrast 3 against the
// card and the field's fill.
func TestStaffFieldsHaveAnEdge(t *testing.T) {
	t.Parallel()
	for _, d := range declarations(t, "admin.css") {
		if d.within == "input, select, textarea" && d.property == "border" && strings.Contains(d.value, "var(--edge)") {
			return
		}
	}
	t.Error("static/admin.css: the rule for input, select and textarea does not draw their border in var(--edge)")
}

// A card's title is a heading, inside the summary where the card opens and
// closes. A disclosure inside a card is not a card and has no heading.
func TestACardThatOpensHasAHeading(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	summary := regexp.MustCompile(`<details class="card[^"]*">\s*(<summary>[^\n]*)`)
	found := 0
	for _, page := range pages {
		text, err := files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range summary.FindAllStringSubmatch(string(text), -1) {
			found++
			if line := match[1]; !strings.HasPrefix(line, "<summary><h2>") {
				t.Errorf("%s: the summary %s does not start with an h2, want the card's title as a heading", page, line)
			}
		}
	}
	if found == 0 {
		t.Error("found no summary in the staff templates, want at least one: the test no longer recognizes them")
	}
}

// Every staff radio button is in a fieldset, whose legend names the
// question to a screen reader.
func TestRadioButtonsAreInAFieldset(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	part := regexp.MustCompile(`<fieldset|</fieldset>|<input type="radio" name="([a-z_]+)"`)
	found := 0
	for _, page := range pages {
		text, err := files.ReadFile(page)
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

// The keyboard first reaches a link past the navigation.
func TestStaffLayoutStartsWithASkipLink(t *testing.T) {
	t.Parallel()
	layout, err := files.ReadFile("templates/admin_layout.html")
	if err != nil {
		t.Fatal(err)
	}
	if text := string(layout); !strings.Contains(text, "{{if .User}}\n<a class=\"skip\" href=\"#main\">Skip to content</a>\n") || !strings.Contains(text, `<main id="main">`) {
		t.Error(`templates/admin_layout.html: the signed-in layout does not start with <a class="skip" href="#main">, or no <main id="main"> is its target`)
	}
}

// An empty list says so in a note in its card, never a spanning table row.
func TestAnEmptyListIsANoteAndNotATableRow(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	for _, page := range pages {
		text, err := files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(text), "colspan") {
			t.Errorf("%s has a table cell with colspan, want a <p class=\"note\"> in place of an empty table", page)
		}
	}
}

// A note right under a field's label is its hint: the field names it, so a
// screen reader reads them together.
func TestAHintIsNamedByItsField(t *testing.T) {
	t.Parallel()
	pages, err := fs.Glob(files, "templates/admin_*.html")
	if err != nil || len(pages) < 20 {
		t.Fatalf("files that match templates/admin_*.html: %v, error %v, want at least 20", pages, err)
	}
	note := regexp.MustCompile(`^\s*(?:\{\{if [^}]*\}\})?<p class="note"([^>]*)>([^<]*)`)
	found := 0
	for _, page := range pages {
		text, err := files.ReadFile(page)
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

// The staff stylesheet's first rule defines its one scale of text sizes and
// weights; no other rule names its own. A media query states a width as a
// range, the file's one form.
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
