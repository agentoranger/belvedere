// Package auth verifies sign-in credentials: a local account's password, the
// second factor of an account that signs in with a password, and the
// identity sources an Administrator configures.
//
// It has no notion of users and no database access. The staff pages pass it
// the submitted input and the stored values.
package auth

import (
	"cmp"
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

// MinPassword and MaxPassword are the length limits, in characters, of a
// password that a user chooses.
const (
	MinPassword = 12
	MaxPassword = 128
)

// DefaultUser and DefaultPassword are the credentials of the first account
// on a fresh install. The first sign-in with them must set a new password.
const (
	DefaultUser     = "admin"
	DefaultPassword = "password"
)

// fullRounds is the PBKDF2-HMAC-SHA256 iteration count for a new hash, the
// count that OWASP recommends.
const fullRounds = 600_000

const (
	scheme  = "pbkdf2-sha256"
	saltLen = 16
	keyLen  = 32
)

// Passwords hashes and checks passwords. The zero value uses fullRounds; a
// test sets fewer rounds.
type Passwords struct {
	Rounds int
}

// Hash returns the stored form of a password. The stored form records its
// own parameters, pbkdf2-sha256$rounds$salt$hash, so a hash made with an
// older iteration count still verifies after the count is raised.
func (p Passwords) Hash(password string) (string, error) {
	rounds := cmp.Or(p.Rounds, fullRounds)
	salt := make([]byte, saltLen)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, password, salt, rounds, keyLen)
	if err != nil {
		return "", fmt.Errorf("hash a password: %w", err)
	}
	enc := base64.RawStdEncoding
	return strings.Join([]string{scheme, strconv.Itoa(rounds), enc.EncodeToString(salt), enc.EncodeToString(key)}, "$"), nil
}

// Check reports whether password matches the stored hash. A stored form
// that cannot be parsed never matches.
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

// Waste does the work of one Check and matches nothing. A sign-in with an
// unknown user name calls it, so that the response takes as long as for a
// wrong password and reveals no more.
func (p Passwords) Waste(password string) {
	_, _ = pbkdf2.Key(sha256.New, password, make([]byte, saltLen), cmp.Or(p.Rounds, fullRounds), keyLen)
}

// Acceptable returns the error message, as the page shows it, for a
// password that a user wants to set, or "" if the password is acceptable.
// Only the length is checked; there are no character-class rules.
func Acceptable(password string) string {
	switch n := utf8.RuneCountInString(password); {
	case !utf8.ValidString(password):
		return "The password contains invalid characters."
	case n < MinPassword:
		return fmt.Sprintf("The password must be at least %d characters.", MinPassword)
	case n > MaxPassword:
		return fmt.Sprintf("The password must be at most %d characters.", MaxPassword)
	}
	return ""
}
