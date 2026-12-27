package system

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode"
)

// The setup code. Root issues one at the container's console, and a page of
// the service exchanges it for the password of the first account. The code
// itself is stored nowhere: root's answer holds only its digest, which
// replaces that of every earlier code.

// SetupFile is root's answer with the digest of the setup code issued last.
const SetupFile = "setup.json"

// SetupLife is how long a setup code works.
const SetupLife = 10 * time.Minute

// setupLength: 16 characters of crypto/rand.Text are 80 bits, which nobody
// guesses in that time, however many attempts a page allows.
const setupLength = 16

// setup is the content of SetupFile.
type setup struct {
	Digest string    `json:"digest"`
	Until  time.Time `json:"until"`
}

// NewSetup returns a new setup code, in groups of four characters, and the
// SetupFile that makes it the one that works.
func NewSetup(now time.Time) (code string, file []byte, err error) {
	plain := rand.Text()[:setupLength]
	for i := 0; i < len(plain); i += 4 {
		code += "-" + plain[i:i+4]
	}
	file, err = json.Marshal(setup{Digest: setupDigest(code), Until: now.Add(SetupLife).UTC()})
	return code[1:], file, err
}

// setupDigest hashes a setup code as a person typed it: in either case, and
// with or without the hyphens.
func setupDigest(typed string) string {
	plain := strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) || r == '-' {
			return -1
		}
		return unicode.ToUpper(r)
	}, typed)
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// Setup returns the digest of a typed setup code, and whether it is the code
// that root issued last and still within its time. One with more time left
// than a new code has was issued before the clock was set back.
func (d *Desk) Setup(typed string, now time.Time) (digest string, works bool) {
	digest = setupDigest(typed)
	var last setup
	if text, err := d.answer(SetupFile); err != nil || json.Unmarshal(text, &last) != nil {
		return digest, false
	}
	left := last.Until.Sub(now)
	return digest, digest == last.Digest && left > 0 && left <= SetupLife
}
