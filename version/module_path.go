package version

import (
	"regexp"
	"strings"
)

var (
	threeNumbers = regexp.MustCompile(`^v?([0-9]+)\.[0-9]+\.[0-9]+`)
	pathMajorR   = regexp.MustCompile(`/v([2-9]|[1-9][0-9]+)(/|$)`)
	gopkgMajorR  = regexp.MustCompile(`^gopkg\.in/(?:[^/]+/)?[^/]+\.v([0-9]+)(?:-unstable)?(?:/|$)`)
	// mavenTrain is a release named by a word, as Spring Cloud did (Hoxton.SR12, Finchley.RELEASE), or
	// by a version with a v in front, as the Google APIs do (v1-rev20220404-1.32.1).
	mavenTrain = regexp.MustCompile(`(?i)^v[0-9]|^[a-z]+[.-](SR[0-9]+|SP[0-9]+|RELEASE|GA|FINAL)$`)
)

// CanPickOf is CanPick for a version of the package pkg. A Go module has its major version in its
// path, so github.com/docker/docker cannot have 29.3.1 without "+incompatible", nor
// github.com/argoproj/argo-cd/v2 a 1.8.6; advisories name both. The rule is MatchPathMajor of
// golang.org/x/mod/module.
func CanPickOf(ecosystem, pkg, v string) bool {
	scheme := SchemeFor(ecosystem)

	return canPick(scheme, v) && (scheme != "go" || inModulePath(pkg, strings.TrimSpace(v)))
}

// IsPlaceholder reports a "0" that has no release date: the first version of an advisory's range,
// or what we store for a package without a version. dated says that a release date is known.
func IsPlaceholder(v string, dated bool) bool { return strings.TrimSpace(v) == "0" && !dated }

func inModulePath(pkg, v string) bool {
	m := threeNumbers.FindStringSubmatch(v)
	if first, _, _ := strings.Cut(pkg, "/"); m == nil || !strings.Contains(first, ".") {
		return m != nil // stdlib, toolchain and the packages of the standard library
	}
	major := m[1]
	if g := gopkgMajorR.FindStringSubmatch(pkg); g != nil {
		return major == g[1] || g[1] == "1" && strings.HasPrefix(strings.TrimPrefix(v, "v"), "0.0.0-")
	}
	// An advisory can name a package inside the module, where the major is not at the end.
	paths := pathMajorR.FindAllStringSubmatch(pkg, -1)
	for _, p := range paths {
		if major == p[1] {
			return true
		}
	}
	if len(paths) > 0 && paths[len(paths)-1][2] == "" {
		return false
	}

	return major == "0" || major == "1" || len(paths) == 0 && strings.HasSuffix(v, "+incompatible")
}

// PickOf is Pick for the package pkg. A version its path cannot have is no candidate, unless it is
// the one that runs.
func PickOf(ecosystem, pkg, running string, candidates []Candidate) Picks {
	kept := make([]Candidate, 0, len(candidates))
	for _, c := range candidates {
		if v := strings.TrimSpace(c.Version); c.Malware || v == running || CanPickOf(ecosystem, pkg, v) {
			kept = append(kept, c)
		}
	}

	return Pick(ecosystem, running, kept)
}
