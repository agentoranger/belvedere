package admin

import (
	"fmt"
	"strconv"
)

// count writes a number for a page the way the pages' own text writes one:
// with a comma between the thousands. With words it also names what is
// counted, by the first word for exactly one and by the last word for every
// other number, so that a page never reads "1 days".
func count(n any, words ...string) (string, error) {
	var value int64
	switch n := n.(type) {
	case int:
		value = int64(n)
	case int64:
		value = n
	default:
		return "", fmt.Errorf("count: %T is not a number the pages count with", n)
	}
	switch {
	case len(words) == 0:
		return thousands(value), nil
	case value == 1:
		return thousands(value) + " " + words[0], nil
	}
	return thousands(value) + " " + words[len(words)-1], nil
}

// counted writes a number with the word for what is counted, which takes
// an s for every number but one: 1 account, 2 accounts.
func counted(n int, one string) string {
	text, _ := count(n, one, one+"s")
	return text
}

// size writes a size in bytes as megabytes with one decimal from one
// megabyte on, and below that as whole kilobytes, rounded up, so that only
// an empty file reads 0 KB.
func size(bytes int64) string {
	if bytes < 1<<20 {
		return thousands((bytes+1023)/1024) + " KB"
	}
	tenths := (bytes*10 + 1<<19) >> 20
	return thousands(tenths/10) + "." + strconv.FormatInt(tenths%10, 10) + " MB"
}

// megabytes writes a size limit of whole megabytes, as a message names it.
func megabytes(limit int64) string {
	return thousands(limit>>20) + " MB"
}

// lengthRule is the message for a text field that must hold from 1 to most
// characters. A message that names a limit is built from the limit the
// code enforces, so that the two cannot differ.
func lengthRule(field string, most int) string {
	return field + " must be 1 to " + thousands(int64(most)) + " characters."
}

// thousands writes a whole number with a comma between its thousands.
func thousands(n int64) string {
	digits := strconv.FormatInt(n, 10)
	for i := len(digits) - 3; i > 0 && digits[i-1] != '-'; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits
}
