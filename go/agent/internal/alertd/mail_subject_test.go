package alertd

import (
	"mime"
	"strings"
	"testing"
)

func TestMailSubjectIsOneEncodedHeader(t *testing.T) {
	if got := mailSubject("[critical] site.down app.example.com"); got != "[critical] site.down app.example.com" {
		t.Fatalf("plain ASCII changed: %q", got)
	}
	long := strings.Repeat("Сайт не отвечает ", 30)
	got := mailSubject(long + "\r\nBcc: someone@example.com")
	for _, line := range strings.Split(got, "\r\n") {
		if len(line) > 78 || strings.HasPrefix(line, "Bcc") {
			t.Fatalf("header line %q", line)
		}
	}
	decoded, err := new(mime.WordDecoder).DecodeHeader(strings.ReplaceAll(got, "\r\n", ""))
	if err != nil || decoded != string([]rune(long)[:200]) {
		t.Fatalf("decoded %q, %v", decoded, err)
	}
	if got := mailSubject("a\r\nBcc: b"); strings.ContainsAny(got, "\r\n") {
		t.Fatalf("header injection: %q", got)
	}
}
