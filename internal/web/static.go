package web

import (
	"io/fs"
	"net/http"
	"strings"
)

// StaticPattern is the pattern of the embedded files.
const StaticPattern = "GET /static/{version}/{file}"

// StaticPath returns the path under which a page links the embedded files
// of a build.
func StaticPath(version string) string {
	return "/static/" + version
}

// Static serves the embedded files under the build's version. A file is
// immutable under its version and a path with another version returns 404,
// so a new release invalidates every cache without a hashing step.
func Static(version string, files fs.FS) http.Handler {
	server := http.FileServerFS(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A name that contains a slash (which an encoded slash produces) is
		// not a file in this folder, and the file server would respond to
		// it with a directory listing.
		if r.PathValue("version") != version || strings.Contains(r.PathValue("file"), "/") {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + r.PathValue("file")
		server.ServeHTTP(w, r2)
	})
}
