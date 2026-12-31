// Package media stores the uploaded logo, dark-mode logo and background
// (picture or video) in one folder of the data directory. Each file's format
// is detected and validated before storing and served with that type. A logo
// is shown as an image, never inlined, so no style or script in an SVG
// applies.
package media

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	_ "image/gif"  // a logo or a background may be a GIF, possibly animated
	_ "image/jpeg" // a logo or a background may be a JPEG
	_ "image/png"  // a logo or a background may be a PNG
	"io"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/web"
)

// The slots a file can be uploaded to.
const (
	Logo       = "logo"
	LogoDark   = "logo-dark"
	Background = "background"
)

// Pattern is the route the files are served on.
const Pattern = "GET /media/{file}"

// Size limits for stored files.
const (
	MaxLogo  = 1 << 20
	MaxImage = 8 << 20
	MaxVideo = 64 << 20
	// MaxUpload is the request body size an upload route must allow: the
	// largest file plus the surrounding form.
	MaxUpload = MaxVideo + 64<<10
	// maxSide is the most pixels along one side of a picture.
	maxSide = 8192
)

// File is one stored file.
type File struct {
	// Name is the name it is served under. It contains part of the file's
	// hash, so a new file in the same slot gets a different name.
	Name string
	// Type is its content type.
	Type string
	Size int64
	// Video is true for a video background.
	Video bool

	path string
}

// URL returns the path the file is served at, or "" when there is no file.
func (f File) URL() string {
	if f.Name == "" {
		return ""
	}
	return "/media/" + f.Name
}

// Shown holds the current file of each slot.
type Shown struct {
	Logo, LogoDark, Background File
}

// kind is a file format that the library accepts.
type kind struct {
	ext, mime string
	video     bool
}

var kinds = map[string]kind{
	"png":  {"png", "image/png", false},
	"jpg":  {"jpg", "image/jpeg", false},
	"gif":  {"gif", "image/gif", false},
	"svg":  {"svg", "image/svg+xml", false},
	"webp": {"webp", "image/webp", false},
	"mp4":  {"mp4", "video/mp4", true},
	"webm": {"webm", "video/webm", true},
}

// place lists the formats a slot accepts and the error for any other.
type place struct {
	kinds []string
	wants web.Problem
}

var places = map[string]place{
	Logo:       {[]string{"png", "jpg", "svg", "gif", "webp"}, "Invalid file type. A logo must be a PNG, JPEG, SVG, GIF, or WebP file."},
	LogoDark:   {[]string{"png", "jpg", "svg", "gif", "webp"}, "Invalid file type. A logo must be a PNG, JPEG, SVG, GIF, or WebP file."},
	Background: {[]string{"png", "jpg", "gif", "webp", "mp4", "webm"}, "Invalid file type. A background must be a PNG, JPEG, GIF, or WebP image, or an MP4 or WebM video."},
}

// limit returns the maximum size in bytes of a file of format k in slot.
func limit(slot string, k kind) int64 {
	switch {
	case slot != Background:
		return MaxLogo
	case k.video, k.ext == "gif":
		// An animated picture is as large as a video, not a photograph.
		return MaxVideo
	default:
		return MaxImage
	}
}

// home is the library's folder in the data directory.
const home = "media"

// Library is the media folder and its files, accessed through the data
// directory's root.
type Library struct {
	root *os.Root
	// fault is what Open found wrong with the stored files.
	fault error

	mu    sync.RWMutex
	files map[string]File
}

// Open reads the folder, creating it if needed, and removes the temporary
// files of unfinished uploads.
func Open(root *os.Root) (*Library, error) {
	if err := root.MkdirAll(home, 0o750); err != nil {
		return nil, fmt.Errorf("media: %w", err)
	}
	entries, err := fs.ReadDir(root.FS(), home)
	if err != nil {
		return nil, fmt.Errorf("media: %w", err)
	}
	l := &Library{root: root, files: map[string]File{}}
	var faults []error
	for _, entry := range entries {
		path := home + "/" + entry.Name()
		slot, ext, _ := strings.Cut(entry.Name(), ".")
		k, known := kinds[ext]
		if _, ok := places[slot]; !ok || !known || !entry.Type().IsRegular() {
			if strings.HasPrefix(entry.Name(), uploadPrefix) {
				_ = root.Remove(path)
			}
			continue
		}
		if first, twice := l.files[slot]; twice {
			// An interrupted replacement: keep one file per slot.
			_ = root.Remove(path)
			faults = append(faults, fmt.Errorf("%s: removed, because %s is already the %s", path, first.path, slot))
			continue
		}
		// An unreadable file leaves its slot empty rather than fail the
		// start.
		file, err := root.Open(path)
		if err != nil {
			faults = append(faults, err)
			continue
		}
		sum := sha256.New()
		size, err := io.Copy(sum, file)
		file.Close()
		if err != nil {
			faults = append(faults, fmt.Errorf("%s: %w", path, err))
			continue
		}
		l.files[slot] = kept(slot, k, sum.Sum(nil), size, path)
	}
	l.fault = errors.Join(faults...)
	return l, nil
}

// Fault returns what Open found wrong, or nil: an unreadable file (its slot
// left empty) or a second file in a slot (removed). The start logs it, as
// nothing else shows why a logo or background is gone.
func (l *Library) Fault() error {
	return l.fault
}

const uploadPrefix = ".upload-"

func kept(slot string, k kind, sum []byte, size int64, path string) File {
	return File{Name: slot + "-" + hex.EncodeToString(sum)[:16] + "." + k.ext, Type: k.mime, Size: size, Video: k.video, path: path}
}

// Shown returns the current file of each slot.
func (l *Library) Shown() Shown {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return Shown{Logo: l.files[Logo], LogoDark: l.files[LogoDark], Background: l.files[Background]}
}

// Read returns the content of a slot's file, for use outside a page, or nil
// for an empty slot or a file larger than most bytes.
func (l *Library) Read(slot string, most int64) []byte {
	l.mu.RLock()
	defer l.mu.RUnlock()
	stored, ok := l.files[slot]
	if !ok || stored.Size > most {
		return nil
	}
	file, err := l.root.Open(stored.path)
	if err != nil {
		return nil
	}
	defer file.Close()
	body, err := io.ReadAll(io.LimitReader(file, most+1))
	if err != nil || int64(len(body)) > most {
		return nil
	}
	return body
}

// Put stores an upload in a slot, replacing the previous file. The upload is
// validated in a temporary file first, so a rejected file changes nothing.
func (l *Library) Put(slot string, upload io.Reader) (File, error) {
	p, ok := places[slot]
	if !ok {
		return File{}, web.Problem("Unknown upload target.")
	}
	name := home + "/" + uploadPrefix + rand.Text()
	tmp, err := l.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return File{}, fmt.Errorf("media: %w", err)
	}
	// After a successful rename this removal does nothing.
	defer l.root.Remove(name)
	defer tmp.Close()

	sum := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(upload, MaxVideo+1))
	if err != nil {
		return File{}, err
	}
	if size == 0 {
		return File{}, web.Problem("Select a file to upload.")
	}
	head := make([]byte, 512)
	n, _ := tmp.ReadAt(head, 0)
	k, known := kinds[sniff(head[:n])]
	if !known || !slices.Contains(p.kinds, k.ext) {
		return File{}, p.wants
	}
	if most := limit(slot, k); size > most {
		return File{}, web.Problem(fmt.Sprintf("The file exceeds the maximum size of %d MB.", most>>20))
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return File{}, fmt.Errorf("media: %w", err)
	}
	switch {
	case k.ext == "svg":
		err = checkSVG(tmp)
	case !k.video:
		err = checkPicture(tmp, k)
	}
	if err != nil {
		return File{}, err
	}
	// Sync before the rename, as atomicfile does, or a power cut could leave
	// the name empty.
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return File{}, fmt.Errorf("media: %w", err)
	}

	path := home + "/" + slot + "." + k.ext
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.root.Rename(name, path); err != nil {
		return File{}, fmt.Errorf("media: %w", err)
	}
	if old := l.files[slot]; old.path != "" && old.path != path {
		_ = l.root.Remove(old.path)
	}
	l.files[slot] = kept(slot, k, sum.Sum(nil), size, path)
	return l.files[slot], nil
}

// Remove deletes the file in a slot, if any.
func (l *Library) Remove(slot string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	old, ok := l.files[slot]
	if !ok {
		return nil
	}
	if err := l.root.Remove(old.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("media: %w", err)
	}
	delete(l.files, slot)
	return nil
}

// notVideo lists the MP4-container brands that are not videos a browser
// plays (HEIC photos, AVIF pictures, audio-only), which would show nothing.
var notVideo = map[string]bool{
	"heic": true, "heix": true, "heim": true, "heis": true, "hevc": true, "hevx": true,
	"mif1": true, "msf1": true, "avif": true, "avis": true, "M4A ": true, "M4B ": true, "crx ": true,
}

// sniff detects a file's format from its first bytes, or "" for a format
// not accepted. The browser's file name is never used.
func sniff(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte("\x89PNG\r\n\x1a\n")):
		return "png"
	case bytes.HasPrefix(head, []byte("GIF87a")), bytes.HasPrefix(head, []byte("GIF89a")):
		return "gif"
	case bytes.HasPrefix(head, []byte{0xFF, 0xD8, 0xFF}):
		return "jpg"
	case len(head) >= 12 && string(head[:4]) == "RIFF" && string(head[8:12]) == "WEBP":
		return "webp"
	case len(head) >= 12 && string(head[4:8]) == "ftyp" && !notVideo[string(head[8:12])]:
		return "mp4"
	// Every Matroska file has this magic number; WebM declares doc type
	// "webm" after it.
	case bytes.HasPrefix(head, []byte{0x1A, 0x45, 0xDF, 0xA3}) && bytes.Contains(head[:min(len(head), 64)], []byte("webm")):
		return "webm"
	case bytes.HasPrefix(bytes.TrimSpace(bytes.TrimPrefix(head, []byte("\xEF\xBB\xBF"))), []byte("<")):
		return "svg"
	}
	return ""
}

// checkPicture checks that a picture's header is valid and its dimensions
// are within maxSide.
func checkPicture(r io.Reader, k kind) error {
	read := func(r io.Reader) (image.Config, error) {
		config, _, err := image.DecodeConfig(r)
		return config, err
	}
	if k.ext == "webp" {
		read = webpConfig
	}
	config, err := read(bufio.NewReader(r))
	if err != nil {
		return web.Problem("The image is corrupt or does not match its file type.")
	}
	if config.Width > maxSide || config.Height > maxSide {
		return web.Problem(fmt.Sprintf("The image is %d x %d pixels. The maximum is %d pixels per side.", config.Width, config.Height, maxSide))
	}
	return nil
}

// webpConfig reads the dimensions of a WebP picture from its first chunk,
// which is one of three: the standard library reads no WebP, and a header is
// all that is checked of any picture.
func webpConfig(r io.Reader) (image.Config, error) {
	head := make([]byte, 30)
	if _, err := io.ReadFull(r, head); err != nil {
		return image.Config{}, err
	}
	little := binary.LittleEndian
	switch chunk := head[20:]; string(head[12:16]) {
	case "VP8 ":
		// A key frame's start code, then each side in 14 bits.
		width, height := int(little.Uint16(chunk[6:])&0x3FFF), int(little.Uint16(chunk[8:])&0x3FFF)
		if chunk[0]&1 == 0 && bytes.Equal(chunk[3:6], []byte{0x9D, 0x01, 0x2A}) && width > 0 && height > 0 {
			return image.Config{Width: width, Height: height}, nil
		}
	case "VP8L":
		// The signature, then each side less one in 14 bits.
		if bits := little.Uint32(chunk[1:]); chunk[0] == 0x2F {
			return image.Config{Width: int(bits&0x3FFF) + 1, Height: int(bits>>14&0x3FFF) + 1}, nil
		}
	case "VP8X":
		// The features, then each side of the canvas less one in 24 bits.
		side := func(b []byte) int { return (int(b[0]) | int(b[1])<<8 | int(b[2])<<16) + 1 }
		return image.Config{Width: side(chunk[4:]), Height: side(chunk[7:])}, nil
	}
	return image.Config{}, errors.New("media: no WebP picture")
}

const svgSpace = "http://www.w3.org/2000/svg"

// checkSVG requires well-formed XML with an SVG root element and no entity
// declarations, which can expand a small file into a huge one.
func checkSVG(r io.Reader) error {
	decoder := xml.NewDecoder(bufio.NewReader(r))
	root := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return web.Problem("The SVG file is not valid XML. Save it with UTF-8 encoding.")
		}
		switch t := token.(type) {
		case xml.Directive:
			if bytes.Contains(bytes.ToUpper(t), []byte("ENTITY")) {
				return web.Problem("SVG files that declare XML entities are not accepted. Export the file as plain SVG.")
			}
		case xml.StartElement:
			if !root && (t.Name.Local != "svg" || t.Name.Space != svgSpace) {
				return web.Problem("The file is XML but not an SVG file.")
			}
			root = true
		}
	}
	if !root {
		return web.Problem("The file is not an SVG file.")
	}
	return nil
}

// open looks up and opens the named file under one lock: a replacement is
// renamed onto the old path and must not be served under the old name,
// which browsers cache permanently.
func (l *Library) open(name string) (File, *os.File) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, f := range l.files {
		if f.Name == name {
			if file, err := l.root.Open(f.path); err == nil {
				return f, file
			}
		}
	}
	return File{}, nil
}

// ServeHTTP serves a stored file under its current name with permanent
// caching. The content security policy keeps an SVG opened directly inert.
func (l *Library) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	found, file := l.open(name)
	if file == nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		http.NotFound(w, r)
		return
	}
	h := w.Header()
	h.Set("Content-Type", found.Type)
	h.Set("Cache-Control", "public, max-age=31536000, immutable")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; sandbox")
	// A file on a slow connection outlasts the server's write timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	http.ServeContent(w, r, "", info.ModTime(), file)
}
