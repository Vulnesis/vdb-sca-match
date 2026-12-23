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
// Read as 4.0.0 it was inside ">= 4.0.0, < 4.1.3" long after 4.1.3 was out. A whole line
// below the fix still matches, such as v44 with "< 46.0.1". A commit or a branch says
// nothing about the version, and a commit that starts with digits must not be compared as
// that number.
func actionVersion(ecosystem, ref string) string {
	ecosystem, tag := strings.ToLower(strings.TrimSpace(ecosystem)), strings.TrimSpace(ref)
	switch ecosystem {
	case "github", "githubactions", "github-actions":
	default:
		return ref
	}
	m := releaseTag.FindStringSubmatch(tag)
	if m == nil {
		return ""
	}
	v := strings.TrimLeft(tag, "vV")
	dots := strings.Count(v, ".")
	moves := v == m[1] && dots < 2
	if ecosystem == "github" { // any project, where 2.7 can be a release of its own
		moves = moves && v != tag && dots == 0
	}
	if !moves {
		return v
	}
	return v + strings.Repeat(".999999999", 2-dots)
}

// namesTag returns the affected row that names a moving tag itself, as the advisory of
// reviewdog/action-setup does with "1": the tag was the compromised thing.
func namesTag(cd *cveData, tag string) (string, bool) {
	tag = strings.TrimLeft(tag, "vV")
	for _, id := range cd.productOrder {
		for _, r := range cd.products[id] {
			if tag != "" && r.status == "affected" && r.lessThan == "" && r.lessThanOrEqual == "" && strings.TrimLeft(r.version, "vV") == tag {
				return r.version, true
			}
		}
	}
	return "", false
}
