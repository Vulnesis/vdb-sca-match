package version

import (
	"regexp"
	"strings"
)

// commitLike is a git commit, also a short one: hex digits with a letter and a digit among them.
var commitLike = regexp.MustCompile(`^(?i:[0-9a-f]{7,64})$`)

// datedVersion is a day with a letter after it, as in "20230721a" and "20240101b1".
var datedVersion = regexp.MustCompile(`^(?i:(19|20)[0-9]{2}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])[a-f][0-9]{0,2})$`)

// IsCommitLike reports a commit, also a short one. "20261224" is a number and may be a version,
// and so is a day with a letter after it.
func IsCommitLike(v string) bool {
	return !datedVersion.MatchString(v) && commitLike.MatchString(v) && strings.ContainsAny(v, "0123456789") && strings.ContainsAny(strings.ToLower(v), "abcdef")
}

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

// IsRelease reports whether a registry can have a release under the name v. In a registry that
// publishes under version numbers a commit is none, and neither is a word such as "submission",
// "weblate-2.9" or "all". What starts with a digit is one even when the scheme cannot order it:
// PyPI has buildbot 0.8.6p1. Such a version is listed and never picked, see
// CanPick. Elsewhere branches and tags are released, so it is true.
func IsRelease(ecosystem, v string) bool {
	if !releaseSchemes[SchemeFor(ecosystem)] {
		return true
	}
	if IsCommitHash(ecosystem, v) {
		return false
	}
	if startsWithDigit.MatchString(v) {
		return true
	}
	// Compare orders "weblate-2.9" and "weblate-2.10". That does not make them releases.
	ok := false
	switch scheme := pickScheme("", ecosystem); scheme {
	case "semver": // a version starts with a number
	case "pep440":
		_, ok = comparePEP440(v, v)
	default:
		_, ok = compareWithScheme(scheme, v, v)
	}
	return ok
}

// NumbersReleases reports whether the registry publishes under version numbers. Elsewhere, as in a
// Linux distribution or for GitHub Actions, a hyphen or a word says nothing about a pre-release.
func NumbersReleases(ecosystem string) bool { return releaseSchemes[SchemeFor(ecosystem)] }

// CanPick reports whether v may be a pick or a recommendation. In a registry that publishes under
// version numbers it must have an order: a version without one, such as a commit with a dot behind
// it or "2023-01-25", is above or below nothing, so no range can say anything about it.
func CanPick(ecosystem, v string) bool { return canPick(SchemeFor(ecosystem), v) }

func canPick(scheme, v string) bool {
	if !releaseSchemes[scheme] {
		return true
	}
	if scheme == "go" && !threeNumbers.MatchString(strings.TrimSpace(v)) {
		return false // "0" is where an advisory begins
	}
	if scheme == "maven" && mavenTrain.MatchString(strings.TrimSpace(v)) {
		return true
	}
	_, ok := CompareScheme(scheme, v, v)

	return ok && !looksLikeCommit(v)
}

var startsWithDigit = regexp.MustCompile(`^\s*[vV]?[0-9]`)

func looksLikeCommit(v string) bool {
	v = strings.TrimSpace(v)
	return commitHashRe.MatchString(v) && strings.ContainsAny(v, "abcdefABCDEF")
}

// compareCommits answers when a or b is a full commit: it equals itself and has no order
// against anything else: 74ea7cf7... is not version 74.
func compareCommits(a, b string) (cmp int, ok, commit bool) {
	if !looksLikeCommit(a) && !looksLikeCommit(b) {
		return 0, false, false
	}
	return 0, strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b)), true
}
