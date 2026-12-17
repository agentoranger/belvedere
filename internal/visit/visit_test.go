package visit

import (
	"strings"
	"testing"
)

func TestParagraphs(t *testing.T) {
	t.Parallel()
	got := Paragraphs("One.\n\n\n\nTwo,\nstill two.\r\n\r\n  \n\nThree.\n")
	want := []string{"One.", "Two,\nstill two.", "Three."}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("%q", got)
	}
}
