// Package auth holds what a sign-in is checked against: a local account's
// password, the second factor of an account that signs in with a password,
// and the sources an Administrator sets up.
//
// It knows no user and no database. The staff pages hand it what was typed
// and what is stored.
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The limits of a password an account chooses.
const (
	MinPassword = 12
	MaxPassword = 128
)

// DefaultUser and DefaultPassword are the first account of a fresh install.
// Its first sign-in has to choose another password.
const (
	DefaultUser     = "admin"
	DefaultPassword = "password"
)

// Rounds is the work a new hash costs: PBKDF2-HMAC-SHA256, at the count
// OWASP recommends.
const Rounds = 600_000

const (
	scheme  = "pbkdf2-sha256"
	saltLen = 16
	keyLen  = 32
)

// Passwords hashes and checks passwords. The zero value does the full work;
// a test sets fewer rounds.
type Passwords struct {
	Rounds int
}

// Hash returns a password's stored form, which names its own parameters:
// pbkdf2-sha256$rounds$salt$hash. A hash made with other rounds therefore
// still checks after the count is raised.
func (p Passwords) Hash(password string) (string, error) {
	rounds := p.Rounds
	if rounds == 0 {
		rounds = Rounds
	}
	salt := make([]byte, saltLen)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, password, salt, rounds, keyLen)
	if err != nil {
		return "", fmt.Errorf("hash a password: %w", err)
	}
	enc := base64.RawStdEncoding
	return strings.Join([]string{scheme, strconv.Itoa(rounds), enc.EncodeToString(salt), enc.EncodeToString(key)}, "$"), nil
}

// Check reports whether a password is the one that was hashed. A stored
// form that cannot be read is no match.
func (p Passwords) Check(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != scheme {
		return false
	}
	rounds, err := strconv.Atoi(parts[1])
	if err != nil || rounds < 1 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, rounds, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// Waste does the work of one check and matches nothing. A sign-in for a
// name that is no account calls it, so that the answer takes as long as a
// wrong password's and says as little.
func (p Passwords) Waste(password string) {
	rounds := p.Rounds
	if rounds == 0 {
		rounds = Rounds
	}
	_, _ = pbkdf2.Key(sha256.New, password, make([]byte, saltLen), rounds, keyLen)
}

// Acceptable says what is wrong with a password an account wants to choose,
// in the words the page shows, or nothing. There is a length and no rule
// about the kinds of characters.
func Acceptable(password string) string {
	switch n := utf8.RuneCountInString(password); {
	case !utf8.ValidString(password):
		return "The password contains invalid characters."
	case n < MinPassword:
		return fmt.Sprintf("The password must be at least %d characters.", MinPassword)
	case n > MaxPassword:
		return fmt.Sprintf("The password must be at most %d characters.", MaxPassword)
	case password == DefaultPassword:
		return "That is the default password. Choose another."
	}
	return ""
}
