package admin

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"
)

// upload reads a multipart form part by part, so that a file streams to its
// store and is never held whole in memory. Every page puts its text fields
// before the file, except the certificate page, whose handler reads the
// whole form.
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
