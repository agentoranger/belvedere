// Package media stores the files an Administrator uploads for the tablet's
// first screen: a logo, a logo for dark mode, and a background that is a
// picture or a video. They are files in one folder of the data directory.
// Each file's format is detected and validated before it is stored, and the
// file is served with the content type that was detected.
//
// A logo is shown as an image and never inlined into a page, so no style of
// the look applies inside an SVG, and no script in an SVG runs.
package media

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"image"
	_ "image/gif"  // a logo or a background may be a GIF, possibly animated
	_ "image/jpeg" // a background may be a JPEG
	_ "image/png"  // a logo or a background may be a PNG
	"io"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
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
	// maxSide is the maximum number of pixels along one side of a picture.
	maxSide = 8192
)

// Problem is the reason a file was rejected, worded for display on the page
// where it was uploaded.
type Problem string

func (p Problem) Error() string { return string(p) }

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
	"mp4":  {"mp4", "video/mp4", true},
	"webm": {"webm", "video/webm", true},
}

// place lists the formats a slot accepts, and the error message for any
// other format.
type place struct {
	kinds []string
	wants Problem
}

var places = map[string]place{
	Logo:       {[]string{"png", "svg", "gif"}, "Invalid file type. A logo must be a PNG, SVG, or GIF file."},
	LogoDark:   {[]string{"png", "svg", "gif"}, "Invalid file type. A logo must be a PNG, SVG, or GIF file."},
	Background: {[]string{"png", "jpg", "gif", "mp4", "webm"}, "Invalid file type. A background must be a PNG, JPEG, or GIF image, or an MP4 or WebM video."},
}

// limit returns the maximum size of a file of a given format in a slot, in
// bytes and as text for the error message.
func limit(slot string, k kind) (int64, string) {
	switch {
	case slot != Background:
		return MaxLogo, "1 MB"
	case k.video, k.ext == "gif":
		// An animated picture is as large as a video, not a photograph.
		return MaxVideo, "64 MB"
	default:
		return MaxImage, "8 MB"
	}
}

// home is the library's folder in the data directory.
const home = "media"

// Library is the media folder and its files. Every file is accessed through
// the data directory's root.
type Library struct {
	root *os.Root
	// fault is what Open found wrong with the stored files.
	fault error

	mu    sync.RWMutex
	files map[string]File
}

// Open reads the folder, creating it if it does not exist. It removes the
// temporary files of uploads that never finished.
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
			// A replacement was interrupted between its two steps. Keep
			// one file per slot and remove the other.
			_ = root.Remove(path)
			faults = append(faults, fmt.Errorf("%s: removed, because %s is already the %s", path, first.path, slot))
			continue
		}
		// A file that cannot be read leaves its slot empty. A picture is not
		// a reason for the service to fail to start.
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

// Fault returns what Open found wrong with the stored files, or nil: a file
// that could not be read, whose slot is empty for that reason, and a second
// file in a slot, which Open removed. Nothing else shows why a logo or a
// background is gone, so the start logs it.
func (l *Library) Fault() error {
	return l.fault
}

const uploadPrefix = ".upload-"

func kept(slot string, k kind, sum []byte, size int64, path string) File {
	return File{Name: slot + "-" + hex.EncodeToString(sum)[:16] + "." + k.ext, Type: k.mime, Size: size, Video: k.video, path: path}
}

// Shown returns the current files. A nil Library has no files.
func (l *Library) Shown() Shown {
	if l == nil {
		return Shown{}
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return Shown{Logo: l.files[Logo], LogoDark: l.files[LogoDark], Background: l.files[Background]}
}

// Read returns the content of the file stored in a slot, for a picture that
// is used somewhere other than a page. It returns nil for an empty slot and
// for a file larger than most bytes.
func (l *Library) Read(slot string, most int64) []byte {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	kept, ok := l.files[slot]
	if !ok || kept.Size > most {
		return nil
	}
	file, err := l.root.Open(kept.path)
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

// Put stores an upload in a slot, replacing the previous file. The upload
// is first written to a temporary file in the same folder and validated
// there, so a rejected file changes nothing.
func (l *Library) Put(slot string, upload io.Reader) (File, error) {
	p, ok := places[slot]
	if l == nil || !ok {
		return File{}, Problem("Unknown upload target.")
	}
	name := home + "/" + uploadPrefix + rand.Text()
	tmp, err := l.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return File{}, fmt.Errorf("media: %w", err)
	}
	// After a successful rename, no file has this name, and the removal
	// does nothing.
	defer l.root.Remove(name)
	defer tmp.Close()

	sum := sha256.New()
	size, err := io.Copy(io.MultiWriter(tmp, sum), io.LimitReader(upload, MaxVideo+1))
	if err != nil {
		return File{}, err
	}
	if size == 0 {
		return File{}, Problem("Select a file to upload.")
	}
	head := make([]byte, 512)
	n, _ := tmp.ReadAt(head, 0)
	k, known := kinds[sniff(head[:n])]
	if !known || !slices.Contains(p.kinds, k.ext) {
		return File{}, p.wants
	}
	if most, words := limit(slot, k); size > most {
		return File{}, Problem("The file exceeds the maximum size of " + words + ".")
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return File{}, fmt.Errorf("media: %w", err)
	}
	switch {
	case k.ext == "svg":
		err = checkSVG(tmp)
	case !k.video:
		err = checkPicture(tmp)
	}
	if err != nil {
		return File{}, err
	}
	if err := tmp.Close(); err != nil {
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

// Remove deletes the file in a slot. Removing from an empty slot does
// nothing.
func (l *Library) Remove(slot string) error {
	if l == nil {
		return nil
	}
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

// notVideo lists the brands of files that use the MP4 container format but
// are not videos a browser plays: phone photographs (HEIC), AVIF pictures,
// and audio-only files. Stored as a video, such a file would show nothing,
// with no explanation.
var notVideo = map[string]bool{
	"heic": true, "heix": true, "heim": true, "heis": true, "hevc": true, "hevx": true,
	"mif1": true, "msf1": true, "avif": true, "avis": true, "M4A ": true, "M4B ": true, "crx ": true,
}

// sniff detects a file's format from its first bytes, and returns "" for a
// format the library does not accept. The file name the browser sent is
// never used.
func sniff(head []byte) string {
	switch {
	case bytes.HasPrefix(head, []byte("\x89PNG\r\n\x1a\n")):
		return "png"
	case bytes.HasPrefix(head, []byte("GIF87a")), bytes.HasPrefix(head, []byte("GIF89a")):
		return "gif"
	case bytes.HasPrefix(head, []byte{0xFF, 0xD8, 0xFF}):
		return "jpg"
	case len(head) >= 12 && string(head[4:8]) == "ftyp" && !notVideo[string(head[8:12])]:
		return "mp4"
	// The magic number is shared by every Matroska file; a WebM file
	// declares its doc type "webm" after it.
	case bytes.HasPrefix(head, []byte{0x1A, 0x45, 0xDF, 0xA3}) && bytes.Contains(head[:min(len(head), 64)], []byte("webm")):
		return "webm"
	case bytes.HasPrefix(bytes.TrimSpace(bytes.TrimPrefix(head, []byte("\xEF\xBB\xBF"))), []byte("<")):
		return "svg"
	}
	return ""
}

// checkPicture reads a picture's header. The file must be a valid picture,
// with dimensions a tablet can handle.
func checkPicture(r io.Reader) error {
	config, _, err := image.DecodeConfig(bufio.NewReader(r))
	if err != nil {
		return Problem("The image is corrupt or does not match its file type.")
	}
	if config.Width > maxSide || config.Height > maxSide {
		return Problem(fmt.Sprintf("The image is %d x %d pixels. The maximum is %d pixels per side.", config.Width, config.Height, maxSide))
	}
	return nil
}

const svgSpace = "http://www.w3.org/2000/svg"

// checkSVG reads the whole file. It must be well-formed XML whose root
// element is an SVG element, and it must declare no entities, because
// entity declarations can make a small file expand into a huge one.
func checkSVG(r io.Reader) error {
	decoder := xml.NewDecoder(bufio.NewReader(r))
	root := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return Problem("The SVG file is not valid XML. Save it with UTF-8 encoding.")
		}
		switch t := token.(type) {
		case xml.Directive:
			if bytes.Contains(bytes.ToUpper(t), []byte("ENTITY")) {
				return Problem("SVG files that declare XML entities are not accepted. Export the file as plain SVG.")
			}
		case xml.StartElement:
			if !root && (t.Name.Local != "svg" || t.Name.Space != svgSpace) {
				return Problem("The file is XML but not an SVG file.")
			}
			root = true
		}
	}
	if !root {
		return Problem("The file is not an SVG file.")
	}
	return nil
}

// open looks up the stored file with the given name and opens it. The
// lookup and the open happen under one lock, because a replacement file is
// renamed onto the old file's path, and it must not be served under the old
// name, which browsers cache permanently.
func (l *Library) open(name string) (File, *os.File) {
	if l == nil {
		return File{}, nil
	}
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

// ServeHTTP serves a stored file under its current name, with permanent
// caching: a replacement file gets a different name. An SVG opened directly
// is as inert as one shown in a page, because the content security policy
// lets it load and run nothing.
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
	if found.Size > MaxImage {
		// On a slow connection, a tablet needs longer to download a video,
		// or a picture of similar size, than the server's normal write
		// timeout allows.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	}
	http.ServeContent(w, r, "", info.ModTime(), file)
}
