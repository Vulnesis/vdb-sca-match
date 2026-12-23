package match

import (
	"strings"
	"testing"
)

func TestActionVersion(t *testing.T) {
	for in, want := range map[[2]string]string{
		{"github", "v4.1.2"}:                        "4.1.2",
		{"github-actions", "v4"}:                    "4.999999999.999999999",
		{"githubactions", "4.1"}:                    "4.1.999999999",
		{"github", "v4.0.0-beta.1"}:                 "4.0.0-beta.1",
		{"github", "v4"}:                            "4.999999999.999999999",
		{"github", "v2.7"}:                          "2.7",
		{"github", "2"}:                             "2",
		{"github", "main"}:                          "",
		{"github", ""}:                              "",
		{"github", strings.Repeat("8f4b", 10)}:      "",
		{"github", strings.Repeat("1234567890", 4)}: "",
		{"npm", "main"}:                             "main",
		{"composer", "v4"}:                          "v4",
	} {
		if got := actionVersion(in[0], in[1]); got != want {
			t.Errorf("actionVersion(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

func TestMatchActionReferences(t *testing.T) {
	for _, c := range []struct {
		ref, from, before string
		want              bool
	}{
		{"v44.0.0", "0", "46.0.1", true},
		{"v44", "0", "46.0.1", true},
		{"v46", "0", "46.0.1", false},
		{"v4", "4.0.0", "4.1.3", false},
		{"v4.1.2", "4.0.0", "4.1.3", true},
		{"v4.1.3", "4.0.0", "4.1.3", false},
		{"main", "0", "46.0.1", false},
		{strings.Repeat("1a2b", 10), "0", "46.0.1", false},
	} {
		q := &fakeQuerier{versionRange: [][]any{vrs("CVE-A", "p", "github", "affected", c.from, c.before)}}
		got := false
		for _, m := range MatchDependencyMust(t, q, Dependency{Name: "o/r", Version: c.ref, Ecosystem: "github"}) {
			got = got || strings.Contains(m.Method, "lessThan")
		}
		if got != c.want {
			t.Errorf("%s in [%s, %s) = %v", c.ref, c.from, c.before, got)
		}
	}
}

// The advisory of reviewdog/action-setup names the tag "1", not a range.
func TestAnAdvisoryCanNameTheTag(t *testing.T) {
	for ref, want := range map[string]bool{"v1": true, "1": true, "v2": false, "v1.0.4": false, "main": false} {
		q := &fakeQuerier{versionRange: [][]any{vrs("CVE-A", "p", "github", "affected", "1", "")}}
		got := false
		for _, m := range MatchDependencyMust(t, q, Dependency{Name: "o/r", Version: ref, Ecosystem: "github-actions"}) {
			got = got || m.Method == "version-range:exact" && m.VulnerableRange == "=1"
		}
		if got != want {
			t.Errorf("%s = %v", ref, got)
		}
	}
}
