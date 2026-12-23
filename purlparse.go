package match

import (
	"net/url"
	"strings"
)

// ParsePurl splits a Package URL into (ecosystem, fullName, version).
//
//	pkg:golang/github.com%2Fcloudflare%2Fcircl@1.6.3 → ("golang", "github.com/cloudflare/circl", "1.6.3")
//	pkg:npm/%40scope%2Fpkg@1.0.0                      → ("npm", "@scope/pkg", "1.0.0")
func ParsePurl(purl string) (ecosystem, fullName, version string) {
	s := strings.TrimPrefix(purl, "pkg:")
	if s == purl || s == "" {
		return "", "", ""
	}
	// Drop subpath (#...) then qualifiers (?...) before splitting the version:
	// per the PURL spec both trail the version, so a value like
	// "4.2?extension=tar.gz" must not leak into the version (it would corrupt
	// the downstream version comparison this engine depends on).
	if h := strings.IndexByte(s, '#'); h >= 0 {
		s = s[:h]
	}
	if q := strings.IndexByte(s, '?'); q >= 0 {
		s = s[:q]
	}
	if at := strings.LastIndex(s, "@"); at >= 0 && !opensScope(s, at) {
		version = s[at+1:]
		s = s[:at]
	}
	ecoPart, namePart, ok := strings.Cut(s, "/")
	if !ok {
		return "", "", unescape(version)
	}
	return ecosystemFromType(ecoPart), unescape(namePart), unescape(version)
}

// opensScope reports whether the "@" at i starts the scope of an npm name that
// is written without %40, as in pkg:npm/@babel/core or pkg:npm/@babel%2Fcore.
// Taken for the version separator, it left no name and the version "babel/core",
// so a dependency without a version, or with one stated beside the purl, was
// looked up as nothing.
func opensScope(s string, i int) bool {
	if i == 0 || s[i-1] != '/' {
		return false
	}
	rest := strings.ToLower(s[i:])

	return strings.Contains(rest, "/") || strings.Contains(rest, "%2f")
}

func unescape(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		return d
	}
	return s
}

func ecosystemFromType(t string) string {
	switch t {
	case "npm", "pypi", "maven", "cargo", "gem", "nuget", "golang",
		"composer", "deb", "rpm", "apk", "github", "hex", "pub", "swift", "cocoapods":
		return t
	case "docker", "oci":
		return "docker"
	default:
		return t
	}
}
