// Package registry says which package registry or distribution an affected row
// ("CVEAffected") is about. The table has no ecosystem column, and a lookup by
// name alone applies Homebrew's "black" to PyPI's: the firewall refused PyPI
// black 26.10.1 because of a Homebrew malware record.
//
// Of answers it in Go and OfSQL in a query. Both read the same tables, and
// TestOfSQLMatchesOf compares them on the same rows.
package registry

import (
	"sort"
	"strings"
)

// Canonical maps a PURL `type` to the ecosystem naming used by
// PackageVersion.ecosystem and the vdb-manager importer (internal/db/ecosystem.go).
func Canonical(purlType string) string {
	switch t := strings.ToLower(strings.TrimSpace(purlType)); t {
	case "golang":
		return "go"
	case "gem":
		return "rubygems"
	case "composer":
		return "packagist"
	case "python", "pip":
		return "pypi"
	default:
		return t
	}
}

// more are registries that malware records name and Evidence does not hold.
// They stay out of Evidence because the scan matcher reads that table too, and
// a new entry there changes which advisories a scan reports.
var more = map[string]struct {
	URLs    []string
	Vendors []string
}{
	"aur":       {URLs: []string{"https://aur.archlinux.org"}, Vendors: []string{"aur"}},
	"vscode":    {URLs: []string{"https://marketplace.visualstudio.com"}, Vendors: []string{"vscode"}},
	"openvsx":   {URLs: []string{"https://open-vsx.org"}, Vendors: []string{"openvsx"}},
	"dockerhub": {URLs: []string{"https://hub.docker.com"}, Vendors: []string{"dockerhub"}},
	"cocoapods": {URLs: []string{"https://cocoapods.org"}, Vendors: []string{"cocoapods"}},
	// Importers write the first address (GitHub, OSV); the second is the one people see.
	"github-actions": {URLs: []string{"https://github.com/marketplace?type=actions", "https://github.com/marketplace/actions"}, Vendors: []string{"github actions"}},
	"terraform":      {URLs: []string{"https://registry.terraform.io"}},
}

// sameAs are ecosystem names that share the advisories of another one.
var sameAs = map[string]string{
	"actions":          "github-actions",
	"chainguard":       "wolfi",
	"container":        "dockerhub",
	"docker":           "dockerhub",
	"githubactions":    "github-actions",
	"go-dev":           "go",
	"homebrew-bottle":  "homebrew",
	"homebrew-cask":    "homebrew",
	"oci":              "dockerhub",
	"vscode-extension": "vscode",
}

var urlRegistry, vendorRegistry = index()

// openVSXVendor is how OSV names Open VSX in a record without an address.
const openVSXVendor = "VSCode:https://open-vsx.org"

func index() (urls, vendors map[string]string) {
	urls, vendors = map[string]string{}, map[string]string{}
	for _, table := range []map[string]struct {
		URLs    []string
		Vendors []string
	}{Evidence, more} {
		for eco, ev := range table {
			for _, u := range ev.URLs {
				urls[u] = eco
			}
			for _, v := range ev.Vendors {
				vendors[v] = eco
			}
		}
	}
	return urls, vendors
}

// Name is the name Of and OfSQL use for an ecosystem or PURL type, or "" when
// no row can be recognised as belonging to it (conda, helm and deb among
// others). A caller must not drop any row for such an ecosystem.
func Name(ecosystem string) string {
	eco := Canonical(ecosystem)
	if s, ok := sameAs[eco]; ok {
		eco = s
	}
	if _, ok := Evidence[eco]; ok {
		return eco
	}
	if _, ok := more[eco]; ok {
		return eco
	}
	return ""
}

// distroTypes are PURL types that every distribution of a family shares.
var distroTypes = map[string]bool{"deb": true, "rpm": true, "apk": true}

// NoSingle reports whether a PURL type is known and names no single registry:
// "deb" is Debian and Ubuntu. A caller can then ask which distribution is meant.
// Name is "" for these and also for a type we do not know, where nothing can
// be asked.
func NoSingle(purlType string) bool { return distroTypes[Canonical(purlType)] }

// Of is the registry an affected row is about, or "" when the row does not say.
//
// The address decides when there is one. The vendor of a malware record is
// often an npm scope or a person, so it is read only without an address, up to
// the first colon ("Debian:14" is Debian). An address that is not in the table
// leaves the row unknown.
func Of(collectionURL, vendor string) string {
	if u := strings.TrimRight(strings.ToLower(collectionURL), "/"); u != "" {
		return urlRegistry[u]
	}
	if strings.EqualFold(vendor, openVSXVendor) {
		return "openvsx"
	}
	v, _, _ := strings.Cut(strings.ToLower(vendor), ":")
	return vendorRegistry[v]
}

// OfSQL is Of as an SQL expression over the "CVEAffected" row called ref. It
// is constant text without placeholders.
func OfSQL(ref string) string {
	url := `rtrim(lower(COALESCE(` + ref + `."collectionURL", '')), '/')`
	vendor := `split_part(lower(COALESCE(` + ref + `.vendor, '')), ':', 1)`
	return `(CASE WHEN ` + url + ` <> '' THEN ` + caseOf(url, urlRegistry) +
		` WHEN lower(` + ref + `.vendor) = ` + quote(strings.ToLower(openVSXVendor)) + ` THEN 'openvsx' ELSE ` + caseOf(vendor, vendorRegistry) + ` END)`
}

// caseOf maps the value of expr through m, and anything else to ”.
func caseOf(expr string, m map[string]string) string {
	byName := map[string][]string{}
	for k, eco := range m {
		byName[eco] = append(byName[eco], quote(k))
	}
	names := make([]string, 0, len(byName))
	for eco := range byName {
		names = append(names, eco)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("CASE")
	for _, eco := range names {
		sort.Strings(byName[eco])
		b.WriteString(" WHEN " + expr + " IN (" + strings.Join(byName[eco], ", ") + ") THEN " + quote(eco))
	}
	b.WriteString(" ELSE '' END")
	return b.String()
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
