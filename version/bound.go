package version

import (
	"net/url"
	"slices"
	"strings"
)

// boundVersion is the version in a bound written as a package URL, and any other bound as it
// is. CVE-2024-41990 ends its range at "pkg:pypi/django@4.2.15".
func boundVersion(bound string) string {
	b := strings.TrimSpace(bound)
	if !strings.HasPrefix(b, "pkg:") {
		return bound
	}
	b, _, _ = strings.Cut(b, "#")
	b, _, _ = strings.Cut(b, "?")
	at := strings.LastIndex(b, "@")
	// "pkg:npm/@scope/name" has no version: the @ of one follows the last slash.
	if at < strings.LastIndex(b, "/") || at < 0 || at == len(b)-1 {
		return bound
	}
	if v, err := url.PathUnescape(b[at+1:]); err == nil {
		return v
	}

	return b[at+1:]
}

// startOf is the first version of a lower bound with a wildcard segment: a range from
// "1.2.x" starts at 1.2. Compared as it is, "x" came after every number, so 1.2.7 was
// before it, and a bound with "*" could not be compared, so 1.1.9 was not.
func startOf(bound string) string {
	if !IsSegmentWildcard(bound) {
		return bound
	}
	segments := strings.Split(strings.TrimSpace(bound), ".")
	n := slices.IndexFunc(segments, func(s string) bool { return IsFullWildcard(stripV(s)) })
	if n == 0 {
		return "0"
	}
	return strings.Join(segments[:n], ".")
}
