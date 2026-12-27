package registry

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	pypiSeparators = regexp.MustCompile(`[-_.]+`)
	versionWithV   = regexp.MustCompile(`^[vV][0-9]`)
	goCommit       = regexp.MustCompile(`[.-][0-9]{14}-[0-9a-f]{12}(\+incompatible)?$`)
	openPart       = regexp.MustCompile(`(^|[.-])[xX]([.-]|$)`)
	commitHash     = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	imageDigest    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	fullVersion    = regexp.MustCompile(`^[vV]?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

// spellings are other names of the very same registry. sameAs is not used here: it also joins
// registries that only share advisories, such as Homebrew's formulas and casks.
var sameRegistryAs = map[string]string{"actions": "github-actions", "githubactions": "github-actions", "go-dev": "go"}

// fixedBy says what a version must look like where every other one is a name that can move to
// another content: the tag of an image, or the tag or branch of a repository. npm, Cargo and Go
// publish only full versions there: "4" and "v1" are ranges, "next-14" is a tag.
var fixedBy = map[string]*regexp.Regexp{
	"oci": imageDigest, "docker": imageDigest, "container": imageDigest, "dockerhub": imageDigest,
	"github-actions": commitHash, "github": commitHash, "gitlab": commitHash, "bitbucket": commitHash,
	"swift": commitHash, "carthage": commitHash, "terraform": commitHash,
	"npm": fullVersion, "cargo": fullVersion, "go": fullVersion,
}

// Release identifies one release of one package, however its registry's rules let the package
// and version be written ("golang" or "go", "Zope.Interface" or "zope-interface"). Two releases
// are the same only when their keys are equal and not empty. The parts of a key are separated
// by a line feed, so it can be stored as text.
//
// It is "" when the three parts do not name one release: one of them is missing, the version is
// a range or a name that can move (see fixedBy), or the type is shared by several distributions
// (see NoSingle). Where a registry's rules are not known here, name and version must be the
// same to the letter. Build text ("+incompatible", "+build.5") is part of the version everywhere.
func Release(ecosystem, name, version string) string {
	eco, name, version := Canonical(ecosystem), strings.TrimSpace(name), strings.TrimSpace(version)
	if s, ok := sameRegistryAs[eco]; ok {
		eco = s
	}
	if eco == "" || name == "" || NoSingle(eco) || strings.ContainsFunc(eco+name+version, unicode.IsControl) {
		return ""
	}
	// "latest", "main", "all" and "*" have no digit. "${lib2.version}" was never filled in.
	if !strings.ContainsAny(version, "0123456789") || strings.ContainsAny(version, "*<>=^~|, $") || strings.Contains(name, "${") || openPart.MatchString(version) {
		return ""
	}
	if form, ok := fixedBy[eco]; ok && !form.MatchString(version) {
		return ""
	}

	switch eco {
	case "pypi":
		name = pypiSeparators.ReplaceAllString(strings.ToLower(name), "-")
		version = strings.ToLower(version)
	case "cargo":
		name = strings.ReplaceAll(strings.ToLower(name), "_", "-")
	case "nuget":
		name, version = strings.ToLower(name), strings.ToLower(version)
	case "maven", "clojars":
		if strings.HasSuffix(strings.ToUpper(version), "-SNAPSHOT") {
			return "" // built again and again
		}
	case "packagist":
		name = strings.ToLower(name)
		if v := strings.ToLower(version); strings.HasPrefix(v, "dev-") || strings.HasSuffix(v, "-dev") || strings.Contains(v, "#") {
			return "" // a branch
		}
	case "go":
		// GitHub takes owner and repository in any letter case, and the commit says which content
		// is meant. A tag does not. The rest of the path is a folder.
		if parts := strings.SplitN(name, "/", 4); len(parts) >= 3 && strings.EqualFold(parts[0], "github.com") && goCommit.MatchString(version) {
			name = strings.ToLower(strings.Join(parts[:3], "/"))
			if len(parts) == 4 {
				name += "/" + parts[3]
			}
		}
	}
	switch eco {
	case "go", "packagist", "npm", "pypi": // elsewhere "v4" and "4" can be two versions
		if versionWithV.MatchString(version) {
			version = version[1:]
		}
	}

	return eco + "\n" + name + "\n" + version
}
