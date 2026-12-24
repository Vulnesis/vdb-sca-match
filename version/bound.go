package version

import (
	"net/url"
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
