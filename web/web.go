// Package web holds the frontend: hand-written HTML templates, CSS and
// JavaScript, and the icon library, with no third-party code and no build
// step. The binary embeds them, so a release is one file.
package web

import (
	"embed"
	"fmt"
	"html/template"
	"regexp"
	"strings"
	"sync"
)

// Files holds three folders: "static", served as it is under the build's
// version, "templates", the html/template files of the pages, and "icons",
// the icon library's one sprite. The library's list is its test's to read.
//
//go:embed static templates icons/desk.svg
var Files embed.FS

var symbol = regexp.MustCompile(`<symbol id="desk-([a-z0-9-]+)" viewBox="0 0 32 32">(.*?)</symbol>`)

// icons reads the sprite once: each symbol's drawing by its name.
var icons = sync.OnceValues(func() (map[string]template.HTML, error) {
	sprite, err := Files.ReadFile("icons/desk.svg")
	if err != nil {
		return nil, err
	}
	// The library sets a fill's strength in a style attribute, which the
	// pages' content security policy does not allow anywhere. The same
	// value works as the attribute of that name.
	drawn := strings.ReplaceAll(string(sprite), `style="opacity:var(--desk-tint, .15)"`, `opacity="var(--desk-tint, .15)"`)
	set := map[string]template.HTML{}
	for _, found := range symbol.FindAllStringSubmatch(drawn, -1) {
		set[found[1]] = template.HTML(`<svg class="icon" viewBox="0 0 32 32" aria-hidden="true" focusable="false">` + found[2] + `</svg>`)
	}
	return set, nil
})

// Icon returns one icon of the library, to be written into a page as it
// is. It is drawn in the colors of the page's theme, through the three
// custom properties the library reads, and it says nothing to a screen
// reader: the words beside it do. A name the library lacks is an error,
// which stops the page that asked for it from being shown wrong.
func Icon(name string) (template.HTML, error) {
	set, err := icons()
	if err != nil {
		return "", err
	}
	icon, ok := set[name]
	if !ok {
		return "", fmt.Errorf("the icon library has no %q", name)
	}
	return icon, nil
}
