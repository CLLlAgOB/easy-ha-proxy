package contract

import (
	"strings"
	"testing"
)

// A secret or a name with a quote or a backslash broke Authelia's YAML while
// the value stood between bare quotes.
func TestAutheliaScalarsAreEncoded(t *testing.T) {
	for _, line := range strings.Split(read(t, autheliaConfigTemplate), "\n") {
		if strings.Contains(line, `"{{ authelia_`) && !strings.Contains(line, "authelia_storage_key") {
			t.Errorf("not encoded: %s", strings.TrimSpace(line))
		}
	}
}
