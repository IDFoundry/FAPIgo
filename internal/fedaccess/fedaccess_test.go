package fedaccess

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestQuoteEntityIDQuotesAShortPrefix: an Entity Identifier is quoted
// whole up to MaxQuotedEntityIDBytes, and a longer one only up to it, cut
// at a character boundary and marked as cut.
func TestQuoteEntityIDQuotesAShortPrefix(t *testing.T) {
	for _, id := range []string{"https://rp.example", strings.Repeat("a", MaxQuotedEntityIDBytes)} {
		if got := QuoteEntityID(id); got != strconv.Quote(id) {
			t.Errorf("QuoteEntityID(%d bytes) = %s, want it whole", len(id), got)
		}
	}
	long := "https://rp.example/" + strings.Repeat("é", 1000) // the cut lands mid-character
	got, err := strconv.Unquote(QuoteEntityID(long))
	if err != nil {
		t.Fatalf("QuoteEntityID(long) isn't a quoted string: %v", err)
	}
	prefix, cut := strings.CutSuffix(got, "…")
	if !cut || !utf8.ValidString(prefix) || !strings.HasPrefix(long, prefix) ||
		len(prefix) > MaxQuotedEntityIDBytes || len(prefix) <= MaxQuotedEntityIDBytes-utf8.UTFMax {
		t.Fatalf("QuoteEntityID(long) = %q, want a valid prefix of nearly %d bytes, marked …", got, MaxQuotedEntityIDBytes)
	}
}
