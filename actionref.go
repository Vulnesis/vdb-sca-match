package match

import (
	"regexp"
	"strings"
)

var releaseTag = regexp.MustCompile(`^[vV]?(\d{1,9}(?:\.\d{1,9}){0,2})(?:[-+].*)?$`)

// actionVersion is the version to compare for a GitHub Action, whose reference is a tag, a
// branch or a commit.
//
// A short tag moves: v4 points at the newest 4.x release, so it is compared as that one.
// Read as 4.0.0 it was inside ">= 4.0.0, < 4.1.3" long after 4.1.3 was out. A commit or a
// branch says nothing about the version, and a commit that starts with digits must not be
// compared as that number.
func actionVersion(ecosystem, ref string) string {
	switch strings.ToLower(strings.TrimSpace(ecosystem)) {
	case "github", "githubactions", "github-actions":
	default:
		return ref
	}
	m := releaseTag.FindStringSubmatch(strings.TrimSpace(ref))
	if m == nil {
		return ""
	}
	v := strings.TrimLeft(strings.TrimSpace(ref), "vV")
	if v != m[1] || strings.Count(v, ".") == 2 {
		return v
	}
	return v + strings.Repeat(".999999999", 2-strings.Count(v, "."))
}
