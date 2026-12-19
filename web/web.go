// Package web holds the frontend: hand-written HTML templates, CSS and
// JavaScript, and the icon library, with no third-party code and no build
// step. The binary embeds them, so a release is a single file.
package web

import (
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"regexp"
	"strings"
	"sync"
)

// files holds "static", served under the build's version, "templates", and
// the icon library's sprite. Only the test reads the library's manifest, so
// it is not embedded.
//
//go:embed static templates icons/desk.svg
var files embed.FS

// Templates and Static are the two folders the service reads.
var Templates, Static = folder("templates"), folder("static")

// folder returns an embedded folder. fs.Sub fails only on an invalid path.
func folder(name string) fs.FS {
	sub, err := fs.Sub(files, name)
	if err != nil {
		panic(err)
	}
	return sub
}

// icons reads the sprite once and returns each symbol's drawing by name.
var icons = sync.OnceValues(func() (map[string]template.HTML, error) {
	sprite, err := files.ReadFile("icons/desk.svg")
	if err != nil {
		return nil, err
	}
	// The content security policy blocks the library's style attribute; the
	// same value works as an opacity attribute.
	drawn := strings.ReplaceAll(string(sprite), `style="opacity:var(--desk-tint, .15)"`, `opacity="var(--desk-tint, .15)"`)
	symbol := regexp.MustCompile(`<symbol id="desk-([a-z0-9-]+)" viewBox="0 0 32 32">(.*?)</symbol>`)
	set := map[string]template.HTML{}
	for _, found := range symbol.FindAllStringSubmatch(drawn, -1) {
		set[found[1]] = template.HTML(`<svg class="icon" viewBox="0 0 32 32" aria-hidden="true" focusable="false">` + found[2] + `</svg>`)
	}
	return set, nil
})

// Icon returns an icon from the library, ready for a page, in the theme's
// colors and hidden from screen readers (the text beside it carries the
// meaning). An unknown name is an error, so the page fails rather than
// rendering wrong.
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
