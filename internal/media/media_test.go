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

func TestPutAcceptsOnlyAllowedFileTypesPerSlot(t *testing.T) {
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
		// A file of exactly the maximum size is accepted.
		{Logo, append(small, make([]byte, MaxLogo-len(small))...), "image/png", false},
		{Logo, animated, "image/gif", false},
		{Logo, []byte(plainSVG), "image/svg+xml", false},
		{LogoDark, []byte(plainSVG), "image/svg+xml", false},
		{Background, small, "image/png", false},
		{Background, append(small, make([]byte, MaxImage-len(small))...), "image/png", false},
		// So is a picture of exactly the maximum width or height.
		{Background, picture(t, "png", maxSide, 1), "image/png", false},
		{Background, picture(t, "png", 1, maxSide), "image/png", false},
		{Background, photo, "image/jpeg", false},
		{Background, animated, "image/gif", false},
		// An animated picture may be as large as a video.
		{Background, append(animated, make([]byte, MaxImage)...), "image/gif", false},
		{Background, mp4, "video/mp4", true},
		{Background, webm, "video/webm", true},
	} {
		file, err := l.Put(test.slot, bytes.NewReader(test.data))
		if err != nil {
			t.Errorf("Put of %s data in the slot %s failed: %v", test.mime, test.slot, err)
			continue
		}
		if file.Type != test.mime || file.Video != test.video || file.Size != int64(len(test.data)) || !strings.HasPrefix(file.URL(), "/media/"+test.slot+"-") {
			t.Errorf("Put of %s data in the slot %s stored %+v; the type, the video flag, the size or the URL prefix /media/<slot>- is wrong", test.mime, test.slot, file)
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
		t.Errorf("files in the media folder: %s, want background.webm logo-dark.svg logo.svg", got)
	}

	before := l.Shown()
	huge := picture(t, "png", maxSide+1, 1)
	for _, test := range []struct {
		name string
		slot string
		data []byte
		want string
	}{
		{"JPEG as a logo", Logo, photo, "A logo must be a PNG, SVG, or GIF file."},
		{"MP4 video as a dark logo", LogoDark, mp4, "A logo must be a PNG, SVG, or GIF file."},
		{"SVG as a background", Background, []byte(plainSVG), "A background must be"},
		{"plain text as a background", Background, []byte("just words"), "A background must be"},
		{"empty upload", Logo, nil, "Select a file"},
		{"unknown slot", "favicon", small, "Unknown upload target"},
		{"SVG logo over the size limit", Logo, append([]byte(plainSVG), make([]byte, MaxLogo)...), "exceeds the maximum size of 1 MB"},
		{"PNG background over the size limit", Background, append(small, make([]byte, MaxImage)...), "exceeds the maximum size of 8 MB"},
		{"PNG truncated to 20 bytes", Logo, small[:20], "corrupt or does not match its file type"},
		{"HEIC image, which has the same container format as MP4", Background, append([]byte{0, 0, 0, 0x18, 'f', 't', 'y', 'p', 'h', 'e', 'i', 'c'}, make([]byte, 64)...), "A background must be"},
		{"M4A audio file", Background, append([]byte{0, 0, 0, 0x18, 'f', 't', 'y', 'p', 'M', '4', 'A', ' '}, make([]byte, 64)...), "A background must be"},
		{"Matroska file that is not WebM", Background, []byte("\x1a\x45\xdf\xa3\x9fB\x82\x88matroska"), "A background must be"},
		{"GIF truncated to its signature", Background, []byte("GIF89a"), "corrupt or does not match its file type"},
		{"animated GIF logo over the size limit", Logo, append(animated, make([]byte, MaxLogo)...), "exceeds the maximum size of 1 MB"},
		{"PNG wider than the maximum", Background, huge, "maximum is 8192 pixels per side"},
		{"PNG taller than the maximum", Background, picture(t, "png", 1, maxSide+1), "maximum is 8192 pixels per side"},
		{"PNG logo one byte over the size limit", Logo, append(small, make([]byte, MaxLogo+1-len(small))...), "exceeds the maximum size of 1 MB"},
		{"PNG background one byte over the size limit", Background, append(small, make([]byte, MaxImage+1-len(small))...), "exceeds the maximum size of 8 MB"},
		{"XML that is not SVG", Logo, []byte(`<html xmlns="http://www.w3.org/1999/xhtml"/>`), "not an SVG"},
		{"SVG without the SVG namespace", Logo, []byte(`<svg/>`), "not an SVG"},
		{"SVG that is not well-formed", Logo, []byte(`<svg xmlns="http://www.w3.org/2000/svg"><g></svg>`), "not valid XML"},
		{"SVG with entity declarations", Logo, []byte(`<!DOCTYPE svg [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;">]><svg xmlns="http://www.w3.org/2000/svg">&b;</svg>`), "entities"},
	} {
		_, err := l.Put(test.slot, bytes.NewReader(test.data))
		var problem Problem
		if !errors.As(err, &problem) || !strings.Contains(string(problem), test.want) {
			t.Errorf("Put, %s: got the error %v, want a Problem that contains %q", test.name, err, test.want)
		}
	}
	if l.Shown() != before {
		t.Error("a rejected upload changed the stored files")
	}
	if left, _ := filepath.Glob(filepath.Join(dir, uploadPrefix+"*")); len(left) != 0 {
		t.Errorf("temporary files of rejected uploads were left behind: %v", left)
	}
}

func TestLibraryServesStoredFilesByName(t *testing.T) {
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
		t.Errorf("GET of the logo: status %d, headers %v; want 200, the SVG as the body, Content-Type image/svg+xml, an immutable Cache-Control and a sandbox Content-Security-Policy", w.Code, w.Header())
	}
	// A video supports range requests, as a player makes them.
	if w := get(l, l.Shown().Background.URL(), "Range", "bytes=0-3"); w.Code != http.StatusPartialContent || w.Body.Len() != 4 || w.Header().Get("Content-Type") != "video/webm" {
		t.Errorf("GET of the video with Range bytes=0-3: status %d, headers %v; want 206, a body of 4 bytes and Content-Type video/webm", w.Code, w.Header())
	}

	// The files on disk are read again at the next start, under the same
	// names, and an unfinished upload is removed. A file of a type that the
	// library does not store fills no slot, whatever its name.
	if err := os.WriteFile(filepath.Join(dir, uploadPrefix+"123"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, LogoDark+".txt"), []byte("not a logo"), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if again.Shown() != l.Shown() {
		t.Errorf("files after the library was opened again: %+v, want %+v", again.Shown(), l.Shown())
	}
	if _, err := os.Stat(filepath.Join(dir, uploadPrefix+"123")); !errors.Is(err, os.ErrNotExist) {
		t.Error("the unfinished upload file was not removed when the library was opened again")
	}

	// A new logo gets a new name, and the old name returns 404. So do a
	// name that never existed and a slot that was emptied.
	other, err := l.Put(Logo, bytes.NewReader(picture(t, "png", 2, 2)))
	if err != nil {
		t.Fatal(err)
	}
	if other.Name == logo.Name || get(l, logo.URL()).Code != http.StatusNotFound || get(l, "/media/logo.png").Code != http.StatusNotFound {
		t.Error("after the logo was replaced, the new file has the old name, or the old URL or /media/logo.png does not return 404")
	}
	if err := l.Remove(Logo); err != nil {
		t.Fatal(err)
	}
	if err := l.Remove(Logo); err != nil {
		t.Errorf("Remove of an empty slot: %v", err)
	}
	if get(l, other.URL()).Code != http.StatusNotFound || l.Shown().Logo.URL() != "" {
		t.Error("after Remove, the logo's URL does not return 404, or Shown still has a logo")
	}
	// A slot whose file is already gone from the folder is emptied all the
	// same.
	if err := os.Remove(filepath.Join(dir, Background+".webm")); err != nil {
		t.Fatal(err)
	}
	if err := l.Remove(Background); err != nil || l.Shown().Background.URL() != "" {
		t.Errorf("Remove of a slot whose file was deleted from the folder: error %v, background URL %q; want no error and an empty slot", err, l.Shown().Background.URL())
	}

	// A nil Library has no files and accepts no uploads.
	var none *Library
	if none.Shown() != (Shown{}) || none.Remove(Logo) != nil {
		t.Error("a nil Library shows files, or its Remove returned an error")
	}
	if _, err := none.Put(Logo, strings.NewReader(plainSVG)); err == nil {
		t.Error("Put on a nil Library returned no error")
	}
	if get(none, logo.URL()).Code != http.StatusNotFound {
		t.Error("a nil Library did not return 404 for a file's URL")
	}
}

// A picture used somewhere other than a page is read whole, and only if it
// is no larger than the limit the caller gives.
func TestReadReturnsFileUpToSizeLimit(t *testing.T) {
	t.Parallel()
	root, dir := data(t)
	l, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if l.Read(Logo, MaxLogo) != nil || (*Library)(nil).Read(Logo, MaxLogo) != nil {
		t.Error("Read of an empty slot, or on a nil Library, returned data")
	}
	small := picture(t, "png", 4, 4)
	if _, err := l.Put(Logo, bytes.NewReader(small)); err != nil {
		t.Fatal(err)
	}
	if got := l.Read(Logo, MaxLogo); !bytes.Equal(got, small) {
		t.Errorf("Read of the logo returned %d bytes, want the %d bytes that were stored", len(got), len(small))
	}
	if got := l.Read(Logo, int64(len(small))); !bytes.Equal(got, small) {
		t.Errorf("Read with a limit equal to the file's size returned %d bytes, want the whole file", len(got))
	}
	if l.Read(Logo, int64(len(small))-1) != nil || l.Read(LogoDark, MaxLogo) != nil {
		t.Error("Read returned data for a file one byte over the limit, or for the empty dark logo slot")
	}

	// A file that replaces one of the same type takes its place in the
	// folder, and is the one read from then on.
	other := picture(t, "png", 2, 2)
	if _, err := l.Put(Logo, bytes.NewReader(other)); err != nil {
		t.Fatal(err)
	}
	if got := l.Read(Logo, MaxLogo); !bytes.Equal(got, other) {
		t.Errorf("Read after the logo was replaced by another PNG returned %d bytes, want the %d bytes of the new file", len(got), len(other))
	}
	// The limit holds for the bytes that are read, also when the file grew
	// in the folder after it was stored.
	if err := os.WriteFile(filepath.Join(dir, Logo+".png"), append(bytes.Clone(other), 0), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := l.Read(Logo, int64(len(other))); got != nil {
		t.Errorf("Read with a limit of %d bytes, of a file that grew to %d bytes in the folder, returned %d bytes; want none", len(other), len(other)+1, len(got))
	}
}

// An upload that replaced a logo by one of another type, and was interrupted
// between its two steps, leaves two files for the slot. The next start keeps
// one, removes the other, and says so for the log.
func TestOpenReportsSecondFileOfSlot(t *testing.T) {
	t.Parallel()
	root, dir := data(t)
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		Logo + ".png":       picture(t, "png", 4, 4),
		Logo + ".svg":       []byte(plainSVG),
		Background + ".jpg": picture(t, "jpg", 4, 4),
	} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if shown := l.Shown(); shown.Logo.Type != "image/png" || shown.Background.Type != "image/jpeg" {
		t.Errorf("files shown after Open found two logos: %+v, want the PNG logo and the JPEG background", shown)
	}
	if fault := l.Fault(); fault == nil || !strings.Contains(fault.Error(), "media/logo.svg: removed") || strings.Contains(fault.Error(), Background) {
		t.Errorf("Fault after Open found two logos: %v, want an error that says media/logo.svg was removed, and nothing about the background", fault)
	}
	if _, err := os.Stat(filepath.Join(dir, Logo+".svg")); !os.IsNotExist(err) {
		t.Errorf("the second logo after Open: os.Stat returned %v, want the file removed", err)
	}
	// The next start finds one file per slot, and nothing to report.
	again, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if fault := again.Fault(); fault != nil || again.Shown().Logo.Type != "image/png" {
		t.Errorf("the library opened again: fault %v, logo %+v, want no fault and the PNG logo", fault, again.Shown().Logo)
	}
}

// A stored file that cannot be read leaves its slot empty and does not stop
// the start. The library gives the reason, for the log.
func TestOpenReportsFileItCannotRead(t *testing.T) {
	t.Parallel()
	root, dir := data(t)
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, Logo+".png")
	if err := os.WriteFile(path, picture(t, "png", 4, 4), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0); err != nil {
		t.Fatal(err)
	}
	if probe, err := os.Open(path); err == nil {
		probe.Close()
		t.Skip("this user reads a file whose mode allows nobody to, so the test cannot make a file unreadable")
	}
	l, err := Open(root)
	if err != nil {
		t.Fatalf("Open with a logo that cannot be read: %v, want no error", err)
	}
	if fault := l.Fault(); l.Shown().Logo.Name != "" || fault == nil || !strings.Contains(fault.Error(), "logo.png") {
		t.Errorf("the library opened with a logo that cannot be read: logo %+v, fault %v; want no logo and a fault that names logo.png", l.Shown().Logo, fault)
	}
}
