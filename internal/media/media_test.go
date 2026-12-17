package media

import (
	"bytes"
	"errors"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const plainSVG = "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\">\r\n" +
	`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><script>alert(1)</script><rect width="10" height="10" fill="currentColor"/></svg>`

func picture(t *testing.T, format string, width, height int) []byte {
	t.Helper()
	var out bytes.Buffer
	img := image.NewGray(image.Rect(0, 0, width, height))
	var err error
	if format == "png" {
		err = png.Encode(&out, img)
	} else {
		err = jpeg.Encode(&out, img, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// moving returns an animated GIF of two frames.
func moving(t *testing.T) []byte {
	t.Helper()
	palette := color.Palette{color.Black, color.White}
	frames := &gif.GIF{}
	for range 2 {
		frames.Image = append(frames.Image, image.NewPaletted(image.Rect(0, 0, 4, 4), palette))
		frames.Delay = append(frames.Delay, 10)
	}
	var out bytes.Buffer
	if err := gif.EncodeAll(&out, frames); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

var (
	mp4  = append([]byte{0, 0, 0, 0x20, 'f', 't', 'y', 'p', 'i', 's', 'o', 'm'}, make([]byte, 64)...)
	webm = append([]byte("\x1a\x45\xdf\xa3\x9fB\x82\x84webm"), make([]byte, 64)...)
)

// data opens a temporary data directory and returns it with the path of the
// library's folder in it.
func data(t *testing.T) (*os.Root, string) {
	t.Helper()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return root, filepath.Join(dir, home)
}

func TestEachPlaceKeepsWhatItIsForAndNothingElse(t *testing.T) {
	t.Parallel()
	root, dir := data(t)
	l, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	small, photo := picture(t, "png", 4, 4), picture(t, "jpg", 4, 4)
	animated := moving(t)
	for _, test := range []struct {
		slot  string
		data  []byte
		mime  string
		video bool
	}{
		{Logo, small, "image/png", false},
		{Logo, animated, "image/gif", false},
		{Logo, []byte(plainSVG), "image/svg+xml", false},
		{LogoDark, []byte(plainSVG), "image/svg+xml", false},
		{Background, small, "image/png", false},
		{Background, photo, "image/jpeg", false},
		{Background, animated, "image/gif", false},
		// An animated picture may be as large as a video.
		{Background, append(animated, make([]byte, MaxImage)...), "image/gif", false},
		{Background, mp4, "video/mp4", true},
		{Background, webm, "video/webm", true},
	} {
		file, err := l.Put(test.slot, bytes.NewReader(test.data))
		if err != nil {
			t.Errorf("%s as %s: %v", test.mime, test.slot, err)
			continue
		}
		if file.Type != test.mime || file.Video != test.video || file.Size != int64(len(test.data)) || !strings.HasPrefix(file.URL(), "/media/"+test.slot+"-") {
			t.Errorf("%s as %s was kept as %+v", test.mime, test.slot, file)
		}
	}
	// One file per slot: replaced files are removed from the folder.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if got := strings.Join(names, " "); got != "background.webm logo-dark.svg logo.svg" {
		t.Errorf("the folder holds %s", got)
	}

	before := l.Shown()
	huge := picture(t, "png", maxSide+1, 1)
	for _, test := range []struct {
		name string
		slot string
		data []byte
		want string
	}{
		{"a photo as a logo", Logo, photo, "A logo must be a PNG, SVG, or GIF file."},
		{"a video as a logo", LogoDark, mp4, "A logo must be a PNG, SVG, or GIF file."},
		{"an SVG as a background", Background, []byte(plainSVG), "A background must be"},
		{"text", Background, []byte("just words"), "A background must be"},
		{"nothing", Logo, nil, "Select a file"},
		{"no such place", "favicon", small, "Unknown upload target"},
		{"a logo over its size", Logo, append([]byte(plainSVG), make([]byte, MaxLogo)...), "exceeds the maximum size of 1 MB"},
		{"a picture over its size", Background, append(small, make([]byte, MaxImage)...), "exceeds the maximum size of 8 MB"},
		{"a picture that is only a header", Logo, small[:20], "corrupt or does not match its file type"},
		{"a phone's photograph, built as an MP4 is", Background, append([]byte{0, 0, 0, 0x18, 'f', 't', 'y', 'p', 'h', 'e', 'i', 'c'}, make([]byte, 64)...), "A background must be"},
		{"sound alone", Background, append([]byte{0, 0, 0, 0x18, 'f', 't', 'y', 'p', 'M', '4', 'A', ' '}, make([]byte, 64)...), "A background must be"},
		{"a Matroska file that is no WebM", Background, []byte("\x1a\x45\xdf\xa3\x9fB\x82\x88matroska"), "A background must be"},
		{"a GIF that is only its first bytes", Background, []byte("GIF89a"), "corrupt or does not match its file type"},
		{"a moving logo over its size", Logo, append(animated, make([]byte, MaxLogo)...), "exceeds the maximum size of 1 MB"},
		{"a picture too wide", Background, huge, "maximum is 8192 pixels per side"},
		{"XML that is no SVG", Logo, []byte(`<html xmlns="http://www.w3.org/1999/xhtml"/>`), "not an SVG"},
		{"an SVG outside its namespace", Logo, []byte(`<svg/>`), "not an SVG"},
		{"an SVG that is not well-formed", Logo, []byte(`<svg xmlns="http://www.w3.org/2000/svg"><g></svg>`), "not valid XML"},
		{"an SVG with entities", Logo, []byte(`<!DOCTYPE svg [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]><svg xmlns="http://www.w3.org/2000/svg">&b;</svg>`), "entities"},
	} {
		_, err := l.Put(test.slot, bytes.NewReader(test.data))
		var problem Problem
		if !errors.As(err, &problem) || !strings.Contains(string(problem), test.want) {
			t.Errorf("%s: %v", test.name, err)
		}
	}
	if l.Shown() != before {
		t.Error("a refused file changed what is kept")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, uploadPrefix+"*")); len(left) != 0 {
		t.Errorf("refused uploads were left behind: %v", left)
	}
}

func TestAKeptFileIsServedAsWhatItIsUnderItsOwnName(t *testing.T) {
	t.Parallel()
	root, dir := data(t)
	l, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	logo, err := l.Put(Logo, strings.NewReader(plainSVG))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Put(Background, bytes.NewReader(webm)); err != nil {
		t.Fatal(err)
	}
	get := func(l *Library, url string, header ...string) *httptest.ResponseRecorder {
		mux := http.NewServeMux()
		mux.Handle(Pattern, l)
		r := httptest.NewRequest("GET", url, nil)
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}
	w := get(l, logo.URL())
	if w.Code != http.StatusOK || w.Body.String() != plainSVG || w.Header().Get("Content-Type") != "image/svg+xml" ||
		w.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" ||
		w.Header().Get("Content-Security-Policy") != "default-src 'none'; style-src 'unsafe-inline'; sandbox" {
		t.Errorf("the logo: %d %v", w.Code, w.Header())
	}
	// A video supports range requests, as a player makes them.
	if w := get(l, l.Shown().Background.URL(), "Range", "bytes=0-3"); w.Code != http.StatusPartialContent || w.Body.Len() != 4 || w.Header().Get("Content-Type") != "video/webm" {
		t.Errorf("a part of the video: %d %v", w.Code, w.Header())
	}

	// The files on disk are read again at the next start, under the same
	// names, and an unfinished upload is removed.
	if err := os.WriteFile(filepath.Join(dir, uploadPrefix+"123"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if again.Shown() != l.Shown() {
		t.Errorf("read again: %+v, kept: %+v", again.Shown(), l.Shown())
	}
	if _, err := os.Stat(filepath.Join(dir, uploadPrefix+"123")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the unfinished upload is still there")
	}

	// A new logo gets a new name, and the old name returns 404. So do a
	// name that never existed and a slot that was emptied.
	other, err := l.Put(Logo, bytes.NewReader(picture(t, "png", 2, 2)))
	if err != nil {
		t.Fatal(err)
	}
	if other.Name == logo.Name || get(l, logo.URL()).Code != http.StatusNotFound || get(l, "/media/logo.png").Code != http.StatusNotFound {
		t.Error("a replaced logo is still served")
	}
	if err := l.Remove(Logo); err != nil {
		t.Fatal(err)
	}
	if err := l.Remove(Logo); err != nil {
		t.Errorf("emptying an empty place: %v", err)
	}
	if get(l, other.URL()).Code != http.StatusNotFound || l.Shown().Logo.URL() != "" {
		t.Error("a removed logo is still there")
	}

	// A nil Library has no files and accepts no uploads.
	var none *Library
	if none.Shown() != (Shown{}) || none.Remove(Logo) != nil {
		t.Error("no library holds something")
	}
	if _, err := none.Put(Logo, strings.NewReader(plainSVG)); err == nil {
		t.Error("no library kept a file")
	}
	if get(none, logo.URL()).Code != http.StatusNotFound {
		t.Error("no library served a file")
	}
}

// A picture used somewhere other than a page is read whole, and only if it
// is no larger than the limit the caller gives.
func TestAKeptFileIsReadWhereItIsSmallEnough(t *testing.T) {
	t.Parallel()
	root, _ := data(t)
	l, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if l.Read(Logo, MaxLogo) != nil || (*Library)(nil).Read(Logo, MaxLogo) != nil {
		t.Error("an empty place was read")
	}
	small := picture(t, "png", 4, 4)
	if _, err := l.Put(Logo, bytes.NewReader(small)); err != nil {
		t.Fatal(err)
	}
	if got := l.Read(Logo, MaxLogo); !bytes.Equal(got, small) {
		t.Errorf("the logo was read as %d bytes of %d", len(got), len(small))
	}
	if got := l.Read(Logo, int64(len(small))); !bytes.Equal(got, small) {
		t.Errorf("a file of exactly the most: %d bytes", len(got))
	}
	if l.Read(Logo, int64(len(small))-1) != nil || l.Read(LogoDark, MaxLogo) != nil {
		t.Error("a file larger than asked for, or another place, was read")
	}
}
