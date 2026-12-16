// Package media keeps the files an Administrator uploads for the tablet's
// first page: a logo, a logo for a dark page, and a background that is a
// picture or a video. They are files in one folder of the data directory,
// each checked for what it is before it is kept, and served as what it was
// checked to be.
//
// A logo is shown as an image and never drawn into a page, so nothing of
// the look reaches into an SVG, and nothing in an SVG runs.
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
	_ "image/gif"  // a logo or a background may be a GIF, which may move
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

// The places a file can be put.
const (
	Logo       = "logo"
	LogoDark   = "logo-dark"
	Background = "background"
)

// Pattern is the route the files are served on.
const Pattern = "GET /media/{file}"

// The limits of what is kept.
const (
	MaxLogo  = 1 << 20
	MaxImage = 8 << 20
	MaxVideo = 64 << 20
	// MaxUpload is the body an upload's route has to let through: the
	// largest file and the form around it.
	MaxUpload = MaxVideo + 64<<10
	// maxSide is the most pixels a picture has along one side.
	maxSide = 8192
)

// Problem is a file that was not kept, in words for the page it was
// uploaded on.
type Problem string

func (p Problem) Error() string { return string(p) }

// File is one kept file.
type File struct {
	// Name is the name it is served under, which holds a part of its hash:
	// another file in the same place has another name.
	Name string
	// Type is its content type.
	Type string
	Size int64
	// Video is true for a background that moves.
	Video bool

	path string
}

// URL is where the file is served, and empty when there is none.
func (f File) URL() string {
	if f.Name == "" {
		return ""
	}
	return "/media/" + f.Name
}

// Shown is what there is in each place.
type Shown struct {
	Logo, LogoDark, Background File
}

// kind is a file format that is kept.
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

// place is what a place takes, and its words for what it does not.
type place struct {
	kinds []string
	wants Problem
}

var places = map[string]place{
	Logo:       {[]string{"png", "svg", "gif"}, "Invalid file type. A logo must be a PNG, SVG, or GIF file."},
	LogoDark:   {[]string{"png", "svg", "gif"}, "Invalid file type. A logo must be a PNG, SVG, or GIF file."},
	Background: {[]string{"png", "jpg", "gif", "mp4", "webm"}, "Invalid file type. A background must be a PNG, JPEG, or GIF image, or an MP4 or WebM video."},
}

// limit is the most bytes a file of a kind may have in a place.
func limit(slot string, k kind) (int64, string) {
	switch {
	case slot != Background:
		return MaxLogo, "1 MB"
	case k.video, k.ext == "gif":
		// A picture that moves is the size of a video, not of a photograph.
		return MaxVideo, "64 MB"
	default:
		return MaxImage, "8 MB"
	}
}

// home is the library's folder in the data directory.
const home = "media"

// Library is the folder and what is in it. Every file is reached through the
// data directory's root.
type Library struct {
	root *os.Root

	mu    sync.RWMutex
	files map[string]File
}

// Open reads the folder, which it makes when it is not there. What an
// upload that never finished left behind is removed.
func Open(root *os.Root) (*Library, error) {
	if err := root.MkdirAll(home, 0o750); err != nil {
		return nil, fmt.Errorf("media: %w", err)
	}
	entries, err := fs.ReadDir(root.FS(), home)
	if err != nil {
		return nil, fmt.Errorf("media: %w", err)
	}
	l := &Library{root: root, files: map[string]File{}}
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
		if _, twice := l.files[slot]; twice {
			// A replacement that stopped between its two steps: one file
			// per place, and the other goes.
			_ = root.Remove(path)
			continue
		}
		// A file that cannot be read leaves its place empty. A picture is no
		// reason for the service not to start.
		file, err := root.Open(path)
		if err != nil {
			continue
		}
		sum := sha256.New()
		size, err := io.Copy(sum, file)
		file.Close()
		if err != nil {
			continue
		}
		l.files[slot] = kept(slot, k, sum.Sum(nil), size, path)
	}
	return l, nil
}

const uploadPrefix = ".upload-"

func kept(slot string, k kind, sum []byte, size int64, path string) File {
	return File{Name: slot + "-" + hex.EncodeToString(sum)[:16] + "." + k.ext, Type: k.mime, Size: size, Video: k.video, path: path}
}

// Shown returns what there is. A library that is not there holds nothing.
func (l *Library) Shown() Shown {
	if l == nil {
		return Shown{}
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return Shown{Logo: l.files[Logo], LogoDark: l.files[LogoDark], Background: l.files[Background]}
}

// Read returns what the file kept in a place holds, for a picture that
// goes somewhere other than into a page. An empty place is nothing, and so
// is a file of more than the bytes named.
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

// Put keeps an upload in a place, in place of what was there. The upload
// is written beside the kept files first and looked at there, so a file
// that is refused changes nothing.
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
	// After the rename there is nothing under this name to remove.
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

// Remove empties a place. An empty place stays empty.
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

// notVideo are the brands of files that are built as an MP4 is and are no
// video a browser plays as one: the photographs of a phone, AVIF pictures,
// and sound alone. Kept as a video, one would show as nothing, unexplained.
var notVideo = map[string]bool{
	"heic": true, "heix": true, "heim": true, "heis": true, "hevc": true, "hevx": true,
	"mif1": true, "msf1": true, "avif": true, "avis": true, "M4A ": true, "M4B ": true, "crx ": true,
}

// sniff names the kind a file's first bytes are of, and nothing for a kind
// that is not kept. The name a browser sent with the file is never asked.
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
	// The mark is every Matroska file's; a WebM names itself after it.
	case bytes.HasPrefix(head, []byte{0x1A, 0x45, 0xDF, 0xA3}) && bytes.Contains(head[:min(len(head), 64)], []byte("webm")):
		return "webm"
	case bytes.HasPrefix(bytes.TrimSpace(bytes.TrimPrefix(head, []byte("\xEF\xBB\xBF"))), []byte("<")):
		return "svg"
	}
	return ""
}

// checkPicture reads a picture's header: it has to be one, of a size a
// tablet can hold.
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

// checkSVG reads the whole text: well-formed XML whose outermost element is
// an SVG's, with no entities of its own, which are how a small file is made
// to unfold into a huge one.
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

// open returns the kept file of that name, opened. The name is looked up
// and the file opened under one lock: a file that takes another's place
// is renamed onto its path, and must not be read under the old name,
// which a browser keeps for good.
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

// ServeHTTP answers with a kept file under its present name, for good: a
// file that replaces it has another name. An SVG that is opened by itself
// is as inert as one in a page: the policy lets it load and run nothing.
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
		// A tablet on a slow link takes longer over a video, or a picture as
		// large as one, than the server gives an answer otherwise.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
	}
	http.ServeContent(w, r, "", info.ModTime(), file)
}
