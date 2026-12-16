package admin

import (
	"errors"
	"io"
	"mime/multipart"
	"net/http"
)

// upload reads a form that carries files, part by part and in the form's
// order, so that a file goes straight to whatever keeps it and is never
// held whole in memory. The pages put their text fields before the file,
// but for the certificate's, whose handler reads the form to its end.
type upload struct {
	parts *multipart.Reader
	// fields are the text fields read so far, by name.
	fields map[string]string
}

// maxField is the most a text field of such a form holds: a choice, a
// name to confirm, a password.
const maxField = 1 << 10

func newUpload(r *http.Request) (*upload, error) {
	parts, err := r.MultipartReader()
	return &upload{parts: parts, fields: map[string]string{}}, err
}

// file returns the form's next file, having read the text fields before
// it. A file field that was left empty arrives without a name and is passed
// over. The error is io.EOF when the form holds no further file.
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

// uploadProblem says, in words for the page, why an upload could not be
// read to its end.
func uploadProblem(err error) (code int, problem string) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return http.StatusRequestEntityTooLarge, "The upload exceeds the maximum size."
	}
	return http.StatusBadRequest, incomplete
}

// incomplete is said of an upload that ended before its form did.
const incomplete = "The upload was incomplete. Try again."
