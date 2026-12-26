package server

import (
	"errors"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// TestAuditCauseIsBoundedPrintableText: AuditEvent.Cause is one line of
// printable UTF-8 of at most maxAuditCauseBytes, whatever an error's text
// holds: a control character, a NUL, a line or direction separator or a
// byte that isn't UTF-8 becomes U+FFFD, and a joined error's lines are
// separated by "; ". A log can't be forged with it, nor a database made
// to refuse the event.
func TestAuditCauseIsBoundedPrintableText(t *testing.T) {
	long := strings.Repeat("é", maxAuditCauseBytes)
	for name, tc := range map[string]struct{ text, want string }{
		"plain":              {`scope "accounts" was not requested`, `scope "accounts" was not requested`},
		"empty":              {"", ""},
		"other scripts":      {"grünt 許可", "grünt 許可"},
		"joined errors":      {errors.Join(errors.New("one"), errors.New("two")).Error(), "one; two"},
		"control characters": {"a\x00b\rc\x1b[31md\u0085e", "a\ufffdb\ufffdc\ufffd[31md\ufffde"},
		"separators":         {"a\u2028b\u202ec\u200bd", "a\ufffdb\ufffdc\ufffdd"},
		"not UTF-8":          {"a\xffb\xc3", "a\ufffdb\ufffd"},
		"at the limit":       {strings.Repeat("a", maxAuditCauseBytes), strings.Repeat("a", maxAuditCauseBytes)},
		"over the limit":     {strings.Repeat("a", maxAuditCauseBytes+1), strings.Repeat("a", maxAuditCauseBytes-len(auditCauseTruncated)) + auditCauseTruncated},
		"cut in a character": {"a" + long, "a" + strings.Repeat("é", (maxAuditCauseBytes-len(auditCauseTruncated)-1)/2) + auditCauseTruncated},
		"grown by cleaning":  {strings.Repeat("\x00", maxAuditCauseBytes), strings.Repeat("\ufffd", (maxAuditCauseBytes-len(auditCauseTruncated))/3) + auditCauseTruncated},
	} {
		t.Run(name, func(t *testing.T) {
			got := auditCause(tc.text)
			if got != tc.want {
				t.Errorf("auditCause(%q) = %q, want %q", tc.text, got, tc.want)
			}
			if len(got) > maxAuditCauseBytes || !utf8.ValidString(got) || strings.ContainsFunc(got, func(r rune) bool { return !unicode.IsGraphic(r) }) {
				t.Errorf("auditCause(%q) = %d bytes %q, want at most %d of printable UTF-8", tc.text, len(got), got, maxAuditCauseBytes)
			}
		})
	}
}
