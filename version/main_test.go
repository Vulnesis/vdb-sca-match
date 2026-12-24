package version

import (
	"fmt"
	"os"
	"testing"
)

// The tests of the hold need registries that are held. The real list is empty, which is
// checked here, before the tests get their own list.
func TestMain(m *testing.M) {
	if len(holdEcosystems) > 0 {
		fmt.Printf("FAIL: %v are held. List a registry only when 90%% of its releases are scanned within 24 hours, then change this check and the README.\n", holdEcosystems)
		os.Exit(1)
	}
	restore := HoldReleasesOf("npm", "pypi", "cargo", "crates.io")
	code := m.Run()
	restore()
	os.Exit(code)
}
