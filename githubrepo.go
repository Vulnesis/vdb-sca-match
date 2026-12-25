package match

import (
	"fmt"
	"strings"
)

// githubHost is the start of an address on github.com, in every form that records write: "https://",
// "git://", "git@github.com:" and none. The host is compared, not the text: google.github.io is
// the address of OSS-Fuzz and says nothing about where a project lives.
const githubHost = `^(?:[a-z+]+://)?(?:[^@/]*@)?(?:www\.)?github\.com`

// githubRepo is the repository ("owner/repo", in lower case) of a pkg:github package: from its purl,
// or from a name that has an owner. It is "" when neither says so. A name alone is no identity: the Go
// module Vulnesis/cli/sast/php is called "php" in an inventory.
func githubRepo(dep Dependency) string {
	name := dep.Name
	if eco, full, _ := ParsePurl(dep.Purl); strings.EqualFold(eco, "github") && full != "" {
		name = full
	}
	owner, rest, ok := strings.Cut(strings.ToLower(strings.TrimSpace(name)), "/")
	repo, _, _ := strings.Cut(rest, "/")
	if repo = strings.TrimSuffix(repo, ".git"); !ok || owner == "" || repo == "" {
		return ""
	}

	return owner + "/" + repo
}

// githubRecordRepo is the repository that a record names, as SQL: "owner/repo"; "elsewhere" for a repo
// field on another host; "owner/" for an address that ends at the owner; an empty string for a record
// on github.com that says neither; and NULL for a record that has nothing to do with GitHub.
func githubRecordRepo(alias string) string {
	repoOf := func(column string) string {
		return fmt.Sprintf(`REGEXP_REPLACE(SUBSTRING(LOWER(%s) FROM '%s[/:]+([^/?#]+/[^/?#]+)'), '\.git$', '')`, column, githubHost)
	}
	return fmt.Sprintf(`CASE
		WHEN BTRIM(COALESCE(%[1]s.repo, '')) <> '' THEN COALESCE(%[2]s, 'elsewhere')
		WHEN LOWER(%[1]s."collectionURL") ~ '%[4]s([/:?#]|$)'
		THEN COALESCE(%[3]s, SUBSTRING(LOWER(COALESCE(%[1]s."packageName", %[1]s.product)) FROM '^[^/ ]+/[^/ ]+'),
			NULLIF(SUBSTRING(LOWER(%[1]s."collectionURL") FROM '%[4]s[/:]+([^/?#]+)'), 'marketplace') || '/', '') END`,
		alias, repoOf("BTRIM("+alias+".repo)"), repoOf(alias+`."collectionURL"`), githubHost)
}

// githubClauses replaces the name and ecosystem conditions for a pkg:github package. A record counts
// when it names the package's repository. One on github.com that names none keeps the match by name,
// and so does a package whose own repository is not known. The name is then the repository's, with or
// without the owner: Vulnesis/cli/sast/php is not "php". An owner in the record's address must agree.
//
// The lookup goes over three names, "owner/repo", the repository and the owner, because the repo
// field has no index: the records of php/php-src are filed as "php". A record with another product
// name is not found, and neither is the record of a project that names its home on another host for a
// package that is a mirror on GitHub. A record of a package registry describes the versions of that
// registry's package and is left out, whatever repository it names. It has the registry's address, or
// its vendor is the registry and its address is elsewhere. A vendor alone proves nothing: "composer" is
// also the vendor of composer/composer.
//
// Placeholders: $1 the names to look up, $2 the repository, $3 the names that count without one, $4 every
// ecosystem vendor, $5 the registry addresses and $6 the owner.
func githubClauses(dep Dependency) (nameA, nameAI, ecoA, ecoAI string, args []any) {
	repo, name := githubRepo(dep), strings.ToLower(strings.TrimSpace(dep.Name))
	owner, short, _ := strings.Cut(repo, "/")
	names, plain := []string{name}, []string{name}
	if repo != "" {
		names, plain = append(names, repo, short, owner), nil
		if name == repo || name == short {
			plain = []string{repo, short}
		}
	}
	byName := func(alias string) string {
		return fmt.Sprintf(`LOWER(COALESCE(%[1]s."packageName", %[1]s.product)) = ANY($1::text[])`, alias)
	}
	byRepo := func(alias string) string {
		return fmt.Sprintf(`(($2 <> '' AND COALESCE(%[2]s, 'elsewhere') = $2
			AND (LOWER(split_part(COALESCE(%[1]s."vendor", ''), ':', 1)) <> ALL($4::text[])
				OR COALESCE(%[1]s."collectionURL", '') = '' OR LOWER(%[1]s."collectionURL") ~ '%[3]s([/:?#]|$)')
			AND RTRIM(LOWER(COALESCE(%[1]s."collectionURL", '')), '/') <> ALL($5::text[]))
			OR (LOWER(COALESCE(%[1]s."packageName", %[1]s.product)) = ANY($3::text[])
			AND LOWER(COALESCE(%[1]s."collectionURL", '')) ~ '%[3]s([/:?#]|$)'
			AND ($2 = '' OR COALESCE(%[2]s, 'elsewhere') IN ('', $6 || '/'))))`, alias, githubRecordRepo(alias), githubHost)
	}
	_, _, registries := nativeOnlyClauses()

	return byName("a"), byName("ai"), byRepo("a"), byRepo("ai"), []any{names, repo, plain, registries[0], registries[1], owner}
}
