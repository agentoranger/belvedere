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

// Every icon the library's list names can be written into a page, and none
// carries what the content security policy would refuse.
func TestEveryIconOfTheLibrary(t *testing.T) {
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
		t.Fatalf("the list names %d icons and the sprite holds %d", len(listed), len(drawn))
	}
	for _, entry := range listed {
		icon, err := Icon(entry.Name)
		if err != nil || entry.Symbol != "desk-"+entry.Name {
			t.Errorf("%s (%s): %v", entry.Name, entry.Symbol, err)
			continue
		}
		drawing := string(icon)
		if strings.Contains(drawing, "style=") || strings.Contains(drawing, "<script") || strings.Contains(drawing, "href") {
			t.Errorf("%s holds what a page may not: %s", entry.Name, drawing)
		}
		if !strings.Contains(drawing, "var(--desk-ink, #122B49)") || !strings.HasSuffix(drawing, "</g></svg>") {
			t.Errorf("%s is not drawn in the theme's ink: %s", entry.Name, drawing)
		}
	}
	if _, err := Icon("no-such-icon"); err == nil {
		t.Error("an icon the library lacks was returned")
	}
}

// Every icon a template names is one the library has. A name it lacks would
// stop the page that asked for it, for whoever got there first.
func TestEveryIconATemplateNamesIsThere(t *testing.T) {
	pages, err := fs.Glob(Files, "templates/*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("the templates: %v, %v", pages, err)
	}
	named := regexp.MustCompile(`\{\{icon "([^"]+)"\}\}`)
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		for _, found := range named.FindAllStringSubmatch(string(text), -1) {
			if _, err := Icon(found[1]); err != nil {
				t.Errorf("%s: %v", page, err)
			}
		}
	}
}

// What an action came to is the layout's to say, once for every staff page:
// a page that printed a notice of its own would be a second way.
func TestOnlyTheLayoutSaysWhatAnActionCameTo(t *testing.T) {
	pages, err := fs.Glob(Files, "templates/admin_*.html")
	if err != nil || len(pages) == 0 {
		t.Fatalf("the templates: %v, %v", pages, err)
	}
	for _, page := range pages {
		text, err := Files.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		layout := page == "templates/admin_layout.html"
		for _, notice := range []string{`<p class="problem" role="alert">{{.Problem}}</p>`, `<p class="ok" role="status">{{.Done}}</p>`} {
			if strings.Contains(string(text), notice) != layout {
				t.Errorf("%s: %s is the layout's, and only the layout's", page, notice)
			}
		}
	}
}

// Each page's script is one module with a budget: the kiosk page's, the
// staff pages', and that of the page a device gets before it is enrolled,
// which keeps the tablet's key. The budget counts lines of code. Comment
// lines and blank lines are free, so that explaining the code never competes
// with writing it, and no line is wider than 100 characters, so that the
// budget cannot be met by packing lines. A script that outgrows its budget
// is a sign that the design went wrong; the answer is not a higher number.
func TestTheScriptsKeepToTheirBudgets(t *testing.T) {
	for name, budget := range map[string]int{"kiosk.js": 320, "admin.js": 110, "device.js": 50} {
		text, err := Files.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		code := 0
		for i, line := range strings.Split(string(text), "\n") {
			if len(line) > 100 {
				t.Errorf("%s line %d is %d characters wide, over 100", name, i+1, len(line))
			}
			if trimmed := strings.TrimSpace(line); trimmed != "" && !strings.HasPrefix(trimmed, "//") {
				code++
			}
		}
		if code > budget {
			t.Errorf("%s has %d lines of code, over its budget of %d", name, code, budget)
		}
		// The count takes a comment to be a line that starts with two slashes.
		if strings.Contains(string(text), "/*") {
			t.Errorf("%s holds a block comment, which the budget would count as code", name)
		}
		// A module asks for nothing from anywhere but the service itself.
		for _, banned := range []string{"import(", "https://", "http://", "eval(", "innerHTML", "document.write"} {
			if strings.Contains(string(text), banned) {
				t.Errorf("%s holds %q", name, banned)
			}
		}
	}
}

// The application's own drawings hold shapes and nothing a page's policy
// would refuse. The picture of the sign-in page paints its ground past its
// own edges, which is why the stylesheet names no color for the half it
// stands in, and leaves it to the browser to lay it in the middle.
func TestTheApplicationsDrawings(t *testing.T) {
	drawings, err := fs.Glob(Files, "static/*.svg")
	if err != nil || len(drawings) != 5 {
		t.Fatalf("the drawings: %v, %v", drawings, err)
	}
	for _, name := range drawings {
		text, err := Files.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, refused := range []string{"<script", "href", "<image", "<text", "<style", "style=", "<foreignObject", "@import", "data:"} {
			if strings.Contains(string(text), refused) {
				t.Errorf("%s holds %q", name, refused)
			}
		}
	}
	picture, err := Files.ReadFile("static/bridge-panel.svg")
	if err != nil {
		t.Fatal(err)
	}
	ground := regexp.MustCompile(`<rect\s+x="-4000"\s+y="-4000"\s+width="8640"\s+height="8840"\s+rx="0"\s+fill="#10283C"`)
	if strings.Contains(string(picture), "preserveAspectRatio") || !ground.Match(picture) {
		t.Error("the picture says where it lies in its box, or does not paint its ground past its edges")
	}
}

// The stylesheets are written for the browsers of today, without a vendor's
// prefix, but for the one the design names: the tablet's tap highlight, which
// no standard property takes away.
func TestTheStylesheetsCarryNoVendorPrefix(t *testing.T) {
	prefixed := regexp.MustCompile(`-(?:webkit|moz|ms|o|apple)-[a-z-]+`)
	for name, allowed := range map[string][]string{"admin.css": nil, "kiosk.css": {"-webkit-tap-highlight-color"}} {
		text, err := Files.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if found := prefixed.FindAllString(string(text), -1); !slices.Equal(found, allowed) {
			t.Errorf("%s holds %q, and may hold %q", name, found, allowed)
		}
	}
}
