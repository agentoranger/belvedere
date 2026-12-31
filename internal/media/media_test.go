package media

import (
	"bytes"
	"encoding/binary"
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
	"slices"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/web"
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

// webp returns the header of a WebP picture of one of the format's three
// kinds, which is all that the library reads of one. The bits beside the
// sides are set: the scale of a lossy picture, the alpha mark of a lossless
// one.
func webp(chunk string, width, height int) []byte {
	body := make([]byte, 10)
	switch chunk {
	case "VP8 ":
		copy(body[3:], []byte{0x9D, 0x01, 0x2A})
		binary.LittleEndian.PutUint16(body[6:], uint16(width)|0xC000)
		binary.LittleEndian.PutUint16(body[8:], uint16(height)|0x4000)
	case "VP8L":
		body[0] = 0x2F
		binary.LittleEndian.PutUint32(body[1:], uint32(width-1)|uint32(height-1)<<14|1<<28)
	case "VP8X":
		body[0] = 0x10
		body[4], body[5], body[6] = byte(width-1), byte((width-1)>>8), byte((width-1)>>16)
		body[7], body[8], body[9] = byte(height-1), byte((height-1)>>8), byte((height-1)>>16)
	}
	return append([]byte("RIFF\x16\x00\x00\x00WEBP"+chunk+"\x0A\x00\x00\x00"), body...)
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

// data opens a temporary data directory and returns it with the library's
// folder path.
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
		// Exactly the maximum size is accepted.
		{Logo, append(small, make([]byte, MaxLogo-len(small))...), "image/png", false},
		{Logo, animated, "image/gif", false},
		{Logo, photo, "image/jpeg", false},
		{LogoDark, photo, "image/jpeg", false},
		// A WebP picture is lossy, lossless or extended, each with a header
		// of its own, and exactly the maximum width or height is accepted.
		{Logo, webp("VP8 ", 4, 4), "image/webp", false},
		{Logo, webp("VP8 ", maxSide, 1), "image/webp", false},
		{Logo, webp("VP8L", 1, maxSide), "image/webp", false},
		{LogoDark, webp("VP8X", maxSide, maxSide), "image/webp", false},
		{Logo, []byte(plainSVG), "image/svg+xml", false},
		{LogoDark, []byte(plainSVG), "image/svg+xml", false},
		{Background, small, "image/png", false},
		{Background, append(small, make([]byte, MaxImage-len(small))...), "image/png", false},
		// So is exactly the maximum width or height.
		{Background, picture(t, "png", maxSide, 1), "image/png", false},
		{Background, picture(t, "png", 1, maxSide), "image/png", false},
		{Background, photo, "image/jpeg", false},
		// A WebP background is a photograph, up to exactly its maximum size.
		{Background, webp("VP8X", maxSide, maxSide), "image/webp", false},
		{Background, append(webp("VP8 ", 4, 4), make([]byte, MaxImage-len(webp("VP8 ", 4, 4)))...), "image/webp", false},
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
	// Replaced files are removed from the folder.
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
		{"MP4 video as a dark logo", LogoDark, mp4, "A logo must be a PNG, JPEG, SVG, GIF, or WebP file."},
		{"AVIF picture as a logo", Logo, append([]byte{0, 0, 0, 0x1C, 'f', 't', 'y', 'p', 'a', 'v', 'i', 'f'}, make([]byte, 64)...), "A logo must be a PNG, JPEG, SVG, GIF, or WebP file."},
		{"AVIF picture as a background", Background, append([]byte{0, 0, 0, 0x1C, 'f', 't', 'y', 'p', 'a', 'v', 'i', 'f'}, make([]byte, 64)...), "A background must be a PNG, JPEG, GIF, or WebP image, or an MP4 or WebM video."},
		{"WebP background one byte over the size limit", Background, append(webp("VP8L", 4, 4), make([]byte, MaxImage+1-len(webp("VP8L", 4, 4)))...), "exceeds the maximum size of 8 MB"},
		{"WebP background wider than the maximum", Background, webp("VP8L", maxSide+1, 2), "The image is 8193 x 2 pixels."},
		{"lossy WebP wider than the maximum", Logo, webp("VP8 ", maxSide+1, 5), "The image is 8193 x 5 pixels."},
		{"lossy WebP taller than the maximum", Logo, webp("VP8 ", 7, maxSide+1), "The image is 7 x 8193 pixels."},
		{"lossless WebP wider than the maximum", Logo, webp("VP8L", maxSide+1, 2), "The image is 8193 x 2 pixels."},
		{"lossless WebP taller than the maximum", Logo, webp("VP8L", 3, maxSide+1), "The image is 3 x 8193 pixels."},
		{"extended WebP wider than the maximum", Logo, webp("VP8X", 70000, 9), "The image is 70000 x 9 pixels."},
		{"extended WebP taller than the maximum", LogoDark, webp("VP8X", 11, 70000), "The image is 11 x 70000 pixels."},
		{"lossy WebP without a width", Logo, webp("VP8 ", 0, 4), "corrupt or does not match its file type"},
		{"lossy WebP without a height", Logo, webp("VP8 ", 4, 0), "corrupt or does not match its file type"},
		{"lossy WebP that starts with no key frame", Logo, func() []byte { w := webp("VP8 ", 4, 4); w[20] = 1; return w }(), "corrupt or does not match its file type"},
		{"lossy WebP without the start code of a frame", Logo, func() []byte { w := webp("VP8 ", 4, 4); w[25] = 0; return w }(), "corrupt or does not match its file type"},
		{"lossless WebP without its signature", Logo, func() []byte { w := webp("VP8L", 4, 4); w[20] = 0; return w }(), "corrupt or does not match its file type"},
		{"WebP whose first chunk is no picture", Logo, webp("EXIF", 4, 4), "corrupt or does not match its file type"},
		{"WebP truncated in its header", Logo, webp("VP8X", 4, 4)[:29], "corrupt or does not match its file type"},
		{"WebP truncated to its signature", Logo, webp("VP8X", 4, 4)[:12], "corrupt or does not match its file type"},
		{"WAV sound, which has the same container format as WebP", Logo, []byte("RIFF\x24\x00\x00\x00WAVEfmt \x10\x00\x00\x00\x01\x00\x01\x00"), "A logo must be a PNG, JPEG, SVG, GIF, or WebP file."},
		{"SVG as a background", Background, []byte(plainSVG), "A background must be"},
		{"plain text as a background", Background, []byte("just words"), "A background must be"},
		{"empty upload", Logo, nil, "Select a file"},
		{"unknown slot", "favicon", small, "Unknown upload target"},
		{"SVG logo over the size limit", Logo, append([]byte(plainSVG), make([]byte, MaxLogo)...), "exceeds the maximum size of 1 MB"},
		{"PNG background over the size limit", Background, append(small, make([]byte, MaxImage)...), "exceeds the maximum size of 8 MB"},
		{"MP4 background over the size limit", Background, append(slices.Clone(mp4), make([]byte, MaxVideo)...), "exceeds the maximum size of 64 MB"},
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
		var problem web.Problem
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
	// A video player makes range requests.
	if w := get(l, l.Shown().Background.URL(), "Range", "bytes=0-3"); w.Code != http.StatusPartialContent || w.Body.Len() != 4 || w.Header().Get("Content-Type") != "video/webm" {
		t.Errorf("GET of the video with Range bytes=0-3: status %d, headers %v; want 206, a body of 4 bytes and Content-Type video/webm", w.Code, w.Header())
	}

	// The next start reads the same files under the same names, removes an
	// unfinished upload, and ignores a file of a type it does not store.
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

	// A replaced, unknown or removed name returns 404.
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
	// A slot whose file is already gone is emptied all the same.
	if err := os.Remove(filepath.Join(dir, Background+".webm")); err != nil {
		t.Fatal(err)
	}
	if err := l.Remove(Background); err != nil || l.Shown().Background.URL() != "" {
		t.Errorf("Remove of a slot whose file was deleted from the folder: error %v, background URL %q; want no error and an empty slot", err, l.Shown().Background.URL())
	}
}

func TestReadReturnsFileUpToSizeLimit(t *testing.T) {
	t.Parallel()
	root, dir := data(t)
	l, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if l.Read(Logo, MaxLogo) != nil {
		t.Error("Read of an empty slot returned data")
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

	// A replacement of the same type takes the same path.
	other := picture(t, "png", 2, 2)
	if _, err := l.Put(Logo, bytes.NewReader(other)); err != nil {
		t.Fatal(err)
	}
	if got := l.Read(Logo, MaxLogo); !bytes.Equal(got, other) {
		t.Errorf("Read after the logo was replaced by another PNG returned %d bytes, want the %d bytes of the new file", len(got), len(other))
	}
	// The limit applies to the bytes read, even if the file grew on disk.
	if err := os.WriteFile(filepath.Join(dir, Logo+".png"), append(bytes.Clone(other), 0), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := l.Read(Logo, int64(len(other))); got != nil {
		t.Errorf("Read with a limit of %d bytes, of a file that grew to %d bytes in the folder, returned %d bytes; want none", len(other), len(other)+1, len(got))
	}
}

// An interrupted replacement by another type leaves two files in a slot;
// the next start keeps one and reports removing the other.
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
	again, err := Open(root)
	if err != nil {
		t.Fatal(err)
	}
	if fault := again.Fault(); fault != nil || again.Shown().Logo.Type != "image/png" {
		t.Errorf("the library opened again: fault %v, logo %+v, want no fault and the PNG logo", fault, again.Shown().Logo)
	}
}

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
