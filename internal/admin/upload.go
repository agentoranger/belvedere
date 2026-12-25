package admin

import (
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
)

// upload reads a multipart form part by part, so that a file streams to its
// store and is never held whole in memory. Every form has its text fields
// before the file, except the one that imports a certificate, which is read
// whole.
type upload struct {
	parts *multipart.Reader
	// fields are the text fields read so far, by name.
	fields map[string]string
}

// maxField fits a choice, a name to confirm, or a password.
const maxField = 1 << 10

func newUpload(r *http.Request) (*upload, error) {
	parts, err := r.MultipartReader()
	return &upload{parts: parts, fields: map[string]string{}}, err
}

// file reads the text fields up to the form's next file and returns it, or
// io.EOF. An empty file field arrives without a file name and is skipped.
func (u *upload) file() (*multipart.Part, error) {
	for {
		part, err := u.parts.NextPart()
		if err != nil {
			return nil, err
		}
		if part.FileName() != "" {
			return part, nil
		}
		text, err := io.ReadAll(io.LimitReader(part, maxField))
		if err != nil {
			return nil, err
		}
		u.fields[part.FormName()] = string(text)
	}
}

// uploadProblem answers an upload that could not be read to the end.
func uploadProblem(err error) (code int, problem string) {
	if tooLarge(err) {
		return http.StatusRequestEntityTooLarge, "The upload exceeds the maximum size."
	}
	return http.StatusBadRequest, incomplete
}

// tooLarge reports whether a read failed on the route's body limit.
func tooLarge(err error) bool {
	_, is := errors.AsType[*http.MaxBytesError](err)
	return is
}

// incomplete answers an upload that ended before its form did.
const incomplete = "Failed to read the upload: the transfer was incomplete. Try again."

// noForm answers an upload route that was sent no upload form.
const noForm = "Failed to read the upload: the request is not a file upload. Try again."

// The limits of the form that imports a certificate: a few files of a few
// kilobytes each, for a certificate, its key, and a chain in a few pieces.
const (
	maxCertificate      = 1 << 20
	maxCertificateFiles = 8
)

// certificateFiles reads the form that imports a certificate: its files, and
// the password exactly as typed, including spaces. A form that cannot be used
// returns the status and the problem to answer it with.
func certificateFiles(r *http.Request) (files [][]byte, password string, code int, problem string) {
	form, err := newUpload(r)
	if err != nil {
		return nil, "", http.StatusBadRequest, noForm
	}
	for {
		file, err := form.file()
		if errors.Is(err, io.EOF) {
			break
		}
		var body []byte
		if err == nil {
			body, err = io.ReadAll(io.LimitReader(file, certs.MaxFile+1))
		}
		if err != nil {
			code, problem = uploadProblem(err)
			return nil, "", code, problem
		}
		if len(body) == 0 {
			continue
		}
		if len(files) == maxCertificateFiles {
			return nil, "", http.StatusRequestEntityTooLarge, fmt.Sprintf("A maximum of %d files can be imported at a time.", maxCertificateFiles)
		}
		files = append(files, body)
	}
	if len(files) == 0 {
		return nil, "", http.StatusBadRequest, "Select the certificate files to import."
	}
	return files, form.fields["password"], 0, ""
}

// importCertificate reads the form that imports a certificate, which is the
// same on every page that has one, and returns what parse makes of it: the
// certificate and notes for the Administrator. A form that cannot be used is
// answered with the page, and the result is nil.
func (h *Handler) importCertificate(w http.ResponseWriter, r *http.Request, user store.User, page func() content,
	parse func(files [][]byte, password string) (*certs.Bundle, []string, error)) (*certs.Bundle, []string) {
	files, password, code, problem := certificateFiles(r)
	if problem != "" {
		h.respond(w, r, user, code, page(), problem)
		return nil, nil
	}
	bundle, notes, err := parse(files, password)
	if problem, refused := problemOf(err); refused {
		h.respond(w, r, user, http.StatusUnprocessableEntity, page(), problem)
		return nil, nil
	}
	if err != nil {
		h.fail(w, r, user, err)
		return nil, nil
	}
	return bundle, notes
}
