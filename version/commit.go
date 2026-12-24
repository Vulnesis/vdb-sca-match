package version

import (
	"regexp"
	"strings"
)

// releaseSchemes are the package registries that publish under version numbers.
var releaseSchemes = map[string]bool{
	"semver": true, "pep440": true, "cargo": true, "nuget": true, "rubygems": true, "composer": true,
	"maven": true, "clojars": true, "gradle": true, "go": true, "pub": true, "hex": true, "rebar3": true,
}

var commitHashRe = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)

// IsCommitHash reports whether v is a full git commit (40 or 64 hex digits) in a registry
// that publishes under version numbers, where it cannot be a release. Advisories name
// commits as the bounds of a source range, and those reached the package inventory. No
// advisory matches a commit, so it looked cleaner than every real release.
//
// A string of digits alone may be a number and is not a commit. Short hashes are not told
// apart from versions either, and a Go pseudo-version (v0.0.0-20210101000000-abcdefabcdef)
// is a release. Ecosystems that do release commits (git, GitHub Actions, containers), and
// unknown ones, never match.
func IsCommitHash(ecosystem, v string) bool {
	return releaseSchemes[SchemeFor(ecosystem)] && looksLikeCommit(v)
}

func looksLikeCommit(v string) bool {
	v = strings.TrimSpace(v)
	return commitHashRe.MatchString(v) && strings.ContainsAny(v, "abcdefABCDEF")
}
