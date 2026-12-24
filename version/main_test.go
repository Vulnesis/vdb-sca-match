package version

import (
	"os"
	"testing"
)

// The tests of the hold need registries that are held.
func TestMain(m *testing.M) {
	restore := HoldReleasesOf("npm", "pypi", "cargo", "crates.io")
	code := m.Run()
	restore()
	os.Exit(code)
}

func TestNoRegistryIsHeldToday(t *testing.T) {
	defer HoldReleasesOf("npm", "pypi", "cargo", "crates.io")()
	HoldReleasesOf()
	for _, eco := range []string{"npm", "pypi", "cargo", "nuget", "go", "maven"} {
		if HoldsNewReleases(eco) {
			t.Errorf("%s is held", eco)
		}
	}
}
