package registry

import (
	"regexp"
	"strings"
)

var (
	pypiSeparators = regexp.MustCompile(`[-_.]+`)
	versionWithV   = regexp.MustCompile(`^[vV][0-9]`)
)

// Release identifies one release of one package, whatever name the registry goes by ("golang" or
// "go", "composer" or "packagist") and however its rules let the package and version be written.
// Two releases are the same only when their keys are equal and not empty.
//
// It is "" when a part is missing: a statement about one release never covers all versions.
// Where a registry's rules are not known here, name and version must be the same to the letter.
// Build text ("+incompatible", "+build.5") counts as part of the version everywhere.
func Release(ecosystem, name, version string) string {
	eco := Name(ecosystem)
	if eco == "" {
		eco = Canonical(ecosystem)
	}
	name, version = strings.TrimSpace(name), strings.TrimSpace(version)
	if eco == "" || name == "" || version == "" || version == "*" || strings.EqualFold(version, "all") {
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
	case "packagist":
		name = strings.ToLower(name)
	case "go":
		// GitHub takes owner and repository in any letter case; other hosts need not. The rest
		// of the path is a folder.
		if parts := strings.SplitN(name, "/", 4); len(parts) >= 3 && strings.EqualFold(parts[0], "github.com") {
			name = strings.ToLower(strings.Join(parts[:3], "/"))
			if len(parts) == 4 {
				name += "/" + parts[3]
			}
		}
	}
	switch eco {
	case "go", "packagist", "npm", "pypi": // elsewhere, as for actions, "v4" and "4" are two tags
		if versionWithV.MatchString(version) {
			version = version[1:]
		}
	}

	return eco + "\x00" + name + "\x00" + version
}
