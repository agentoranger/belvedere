package admin

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"
)

// upload reads a multipart form part by part, in the form's order, so that
// a file is streamed directly to where it is stored and is never held
// whole in memory. Every page puts its text fields before the file, except
// the certificate page, whose handler reads the whole form.
type upload struct {
	parts *multipart.Reader
	// fields are the text fields read so far, by name.
	fields map[string]string
}

// maxField is the maximum size of a text field in such a form: a choice, a
// name to confirm, a password.
const maxField = 1 << 10

func newUpload(r *http.Request) (*upload, error) {
	parts, err := r.MultipartReader()
	return &upload{parts: parts, fields: map[string]string{}}, err
}

// file returns the form's next file, after reading the text fields that
// precede it. An empty file field arrives without a file name and is
// skipped. The error is io.EOF when the form has no further file.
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

// uploadProblem returns the status code and the page's message for an
// upload that could not be read to the end.
func uploadProblem(err error) (code int, problem string) {
	if tooLarge(err) {
		return http.StatusRequestEntityTooLarge, "The upload exceeds the maximum size."
	}
	return http.StatusBadRequest, incomplete
}

// tooLarge reports whether a read failed because the request's body is
// larger than its route allows.
func tooLarge(err error) bool {
	_, is := errors.AsType[*http.MaxBytesError](err)
	return is
}

// incomplete is the message for an upload that ended before its form did.
const incomplete = "Failed to read the upload: the transfer was incomplete. Try again."
