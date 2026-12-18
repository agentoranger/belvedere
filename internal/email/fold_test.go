package email

import (
	"strings"
	"testing"
	"time"
)

// folded returns what fold makes of a header. A fold that never returns
// writes line breaks without end and would fill the machine's memory, so
// folded panics after two seconds: only a panic stops the whole test run.
func folded(header string) string {
	done := make(chan string, 1)
	go func() { done <- fold(header) }()
	select {
	case got := <-done:
		return got
	case <-time.After(2 * time.Second):
		panic("fold did not return within two seconds for a header of " + header[:20] + "...: it no longer ends")
	}
}

// A line of a header should have at most 78 characters, and a header can
// be broken only at a space (RFC 5322, sections 2.1.1 and 2.2.3). A word
// longer than a line therefore stays whole, also on a continuation line,
// which starts with the space of the break and has no other. The header is
// broken again at the first space after the word, or not at all.
func TestFoldKeepsALongWordWholeOnAContinuationLine(t *testing.T) {
	t.Parallel()
	x := func(n int) string { return strings.Repeat("x", n) }
	for name, tt := range map[string]struct{ header, want string }{
		"a long word after the first break, and a word after it": {
			"Subject: " + x(60) + " " + x(90) + " tail", "Subject: " + x(60) + "\r\n " + x(90) + "\r\n tail"},
		"a long word that ends the header": {
			"Subject: " + x(60) + " " + x(90), "Subject: " + x(60) + "\r\n " + x(90)},
		"a continuation line of exactly 77 characters": {
			"Subject: " + x(60) + " " + x(76), "Subject: " + x(60) + "\r\n " + x(76)},
		"a continuation line of 76 characters": {
			"Subject: " + x(60) + " " + x(75), "Subject: " + x(60) + "\r\n " + x(75)},
		"two long words in a row": {
			"Subject: " + x(60) + " " + x(90) + " " + x(80) + " tail", "Subject: " + x(60) + "\r\n " + x(90) + "\r\n " + x(80) + "\r\n tail"},
		"a long word, then words that fit one line": {
			"Subject: " + x(60) + " " + x(90) + " one two three", "Subject: " + x(60) + "\r\n " + x(90) + "\r\n one two three"},
	} {
		got := folded(tt.header)
		if got != tt.want {
			t.Errorf("folding a header with %s:\n got %q\nwant %q", name, got, tt.want)
		}
		// Unfolding removes each line break that a space follows, and must
		// give the header back.
		if back := strings.ReplaceAll(got, "\r\n ", " "); back != tt.header || strings.Count(got, "\r\n") != strings.Count(got, "\r\n ") {
			t.Errorf("the folded header with %s does not unfold to the header: %q", name, got)
		}
	}
}
