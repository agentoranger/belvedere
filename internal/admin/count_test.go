package admin

import (
	"strconv"
	"testing"
	"time"
)

// A count has a comma between its thousands, and its word matches its
// number: the singular for exactly one, the plural for every other number.
func TestCountGroupsThousandsAndMatchesTheWordToTheNumber(t *testing.T) {
	t.Parallel()
	tests := []struct {
		n     any
		words []string
		want  string
	}{
		{0, []string{"day", "days"}, "0 days"},
		{1, []string{"day", "days"}, "1 day"},
		{2, []string{"day", "days"}, "2 days"},
		{int64(1), []string{"event", "events"}, "1 event"},
		{999, []string{"page", "pages"}, "999 pages"},
		{1000, []string{"page", "pages"}, "1,000 pages"},
		{int64(51200), []string{"page", "pages"}, "51,200 pages"},
		{1234567, []string{"message", "messages"}, "1,234,567 messages"},
		{4096, nil, "4,096"},
		{100, nil, "100"},
		{-1, []string{"day", "days"}, "-1 days"},
		{-1234, nil, "-1,234"},
		{-123, nil, "-123"},
	}
	for _, test := range tests {
		if got, err := count(test.n, test.words...); err != nil || got != test.want {
			t.Errorf("count(%v, %q) = %q, %v; want %q and no error", test.n, test.words, got, err, test.want)
		}
	}
	if got, err := count("7", "day", "days"); err == nil {
		t.Errorf("count of the text \"7\" = %q without an error; want an error, because only whole numbers are counted", got)
	}
}

// A size is in whole kilobytes, rounded up, below one megabyte and in
// megabytes with one decimal from there on, with a comma between thousands.
func TestSizeChoosesTheUnitAndGroupsThousands(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		bytes int64
		want  string
	}{
		{0, "0 KB"},
		{1, "1 KB"},
		{1024, "1 KB"},
		{1025, "2 KB"},
		{4096, "4 KB"},
		{1<<20 - 1, "1,024 KB"},
		{1 << 20, "1.0 MB"},
		{1<<20 + 1, "1.0 MB"},
		{3 << 19, "1.5 MB"},
		{200 << 20, "200.0 MB"},
		{2047 << 20, "2,047.0 MB"},
		{5<<30 + 100_000_000, "5,215.4 MB"},
	} {
		if got := size(test.bytes); got != test.want {
			t.Errorf("size(%d) = %q, want %q", test.bytes, got, test.want)
		}
	}
}

// A message that names a limit is built from the limit, and writes it the
// way the pages write numbers. The notice for too many attempts names the
// window of the rate limits that refuse them.
func TestMessagesNameTheLimitTheyAreBuiltFrom(t *testing.T) {
	t.Parallel()
	for _, test := range []struct{ got, want string }{
		{megabytes(64 << 20), "64 MB"},
		{megabytes(2048 << 20), "2,048 MB"},
		{megabytes(maxUpload), strconv.Itoa(maxUpload>>20) + " MB"},
		{lengthRule("Label", 50), "Label must be 1 to 50 characters."},
		{lengthRule("Display name", 1_000), "Display name must be 1 to 1,000 characters."},
		{tooManyAttempts, "Too many attempts. Try again in " + strconv.Itoa(int(signInWindow/time.Minute)) + " minutes."},
	} {
		if test.got != test.want {
			t.Errorf("a message reads %q, want %q", test.got, test.want)
		}
	}
}
