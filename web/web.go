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

// files holds three folders: "static", served unchanged under the build's
// version; "templates", the html/template files of the pages; and "icons",
// the icon library's single sprite. Only the test reads the library's
// manifest, so it is not embedded.
//
//go:embed static templates icons/desk.svg
var files embed.FS

// Templates and Static are the two folders the service reads, each as a
// file system of its own.
var Templates, Static = folder("templates"), folder("static")

// folder returns one of the embedded folders. fs.Sub fails only for a name
// that is not a valid path, which none of the names above is.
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
	// The library sets a fill's opacity in a style attribute, which the
	// pages' content security policy does not allow. The same value works
	// as an opacity attribute.
	drawn := strings.ReplaceAll(string(sprite), `style="opacity:var(--desk-tint, .15)"`, `opacity="var(--desk-tint, .15)"`)
	symbol := regexp.MustCompile(`<symbol id="desk-([a-z0-9-]+)" viewBox="0 0 32 32">(.*?)</symbol>`)
	set := map[string]template.HTML{}
	for _, found := range symbol.FindAllStringSubmatch(drawn, -1) {
		set[found[1]] = template.HTML(`<svg class="icon" viewBox="0 0 32 32" aria-hidden="true" focusable="false">` + found[2] + `</svg>`)
	}
	return set, nil
})

// Icon returns one icon from the library, ready to be written into a page
// unchanged. It is drawn in the colors of the page's theme, through the
// three custom properties the library reads, and it is hidden from screen
// readers: the text beside it carries the meaning. A name the library
// lacks is an error, so that the page that requested it fails instead of
// rendering incorrectly.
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
