package match

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"strconv"
	"strings"

	ver "github.com/Vulnesis/vdb-sca-match/version"
	"github.com/jackc/pgx/v5"
)

// affectedFacts summarises, per cveId, what affected-version evidence was seen
// for the package — independent of whether the installed version matched. It
// drives wildcard suppression: a specific affected range ANYWHERE in a CVE's
// alias group discards an over-broad "*".
type affectedFacts struct {
	hasWildcard bool
	hasSpecific bool // any exact version or bounded range (the union of the two below)

	// hasBounded: a range with a real upper bound. It says the package WAS fixed, so it
	// contradicts any claim that every version is affected.
	hasBounded bool
	// unreadEnds are the starts of the ranges whose end names no version ("unspecified"), except those
	// that start after the installed version. Nobody can say where they end, so they are no evidence of
	// a fix, and only a range with a real upper bound that holds their start closes them.
	unreadEnds []string
	// hasOpenRange: "introduced X, never fixed" (a concrete start, lessThan "*"). OSV
	// writes the enumerated releases next to it as `versions`; they are the range
	// spelled out, not a contradiction of it.
	hasOpenRange bool
	// openVersion: such a range starts at a release. openCommits are the commits where the others
	// start, and endedCommits the commits where a range starts that was fixed in a commit.
	openVersion bool
	// bareWildcard: "*" with no start, which says no more than that the range is not known.
	bareWildcard              bool
	openCommits, endedCommits []string

	// ranges are the bounded affected ranges stated for this id, with the source that
	// stated each. They let a group compare how finely each id describes the same span.
	ranges []factRange
}

// factRange is one bounded affected range of an id.
type factRange struct {
	lower, lt, lte, vt, src string
}

// verChange is a CVE 5.1 in-range status step ({at, status}).
type verChange struct {
	at     string
	status string
}

// affRow is one CVEAffectedVersion row, normalised.
type affRow struct {
	status          string // lowercased: "affected" | "unaffected" | …
	src             string // the source that stated the row (cve.org, github, osv, ...)
	versionType     string
	version         string
	lessThan        string
	lessThanOrEqual string
	changes         []verChange
}

// cveData groups the affected rows of one cveId by product (affectedId).
type cveData struct {
	source       string
	tagged       bool // a row names the release in its vendor (Debian:12)
	products     map[string][]affRow
	productOrder []string
}

// versionRangeCVELimit bounds the vulnerabilities that are checked for one package, the most recently
// published first. The packages of a language registry stay far below it. A project such as linux does
// not, when it is asked for without an ecosystem: the older ones are not checked, and
// Dependency.Unchecked says how many. It is a variable for the tests.
var versionRangeCVELimit = 2000

// readsWhole reports a lookup without that limit: a distribution's own records for one release
// (ownRecords). Debian 12 has about 15,000 for linux, and half of those that affect its current kernel
// are not among the newest 2,000. Without a release the records of all releases would be read, so the
// limit stays, except for Arch and Wolfi, which have no releases.
// It is a variable for the tests, which compare both reads.
var readsWhole = func(dep Dependency) bool {
	distro := CanonicalEcosystem(dep.Ecosystem)
	return distributions[distro] && (strings.TrimSpace(dep.Release) != "" || distro == "arch" || distro == "wolfi")
}

// matchVersionRange queries CVEAffected + CVEAffectedVersion for candidates keyed
// by package name and ecosystem, then decides affected status per CVE using the
// CVE 5.1 precedence (exact > range > wildcard), per-product unaffected
// suppression, and lower-bound/segment-wildcard/changes[] handling. It also
// returns per-cveId affectedFacts for the alias-collated wildcard suppression in
// MatchDependency. The inner subquery bounds the candidate set to
// versionRangeCVELimit distinct CVEs (most-recently-published first); a CVE's
// version rows are never truncated mid-product because the outer query
// re-selects every row for the surviving cveIds.
// versionRangeEcoClauses builds the ecosystem-scoping predicate for the
// CVEAffected name match in two forms — aliased (`a.`-qualified, for the outer
// query) and bare (for the inner cveId subquery) — plus the positional args to
// append after $1 (dep.Name). Three regimes:
//
//	empty ecosystem      → "TRUE": name-only (unchanged behavior for callers that
//	                       don't carry an ecosystem, e.g. CPE-only lookups).
//	known ecosystem      → collectionURL = ANY(registry urls) OR vendor = ANY(vendors).
//	unmapped, non-empty  → legacy `collectionURL LIKE '%eco%'` so an exotic
//	                       ecosystem still matches rather than silently dropping.
func versionRangeEcoClauses(eco string) (outer, inner string, args []any) {
	if strings.TrimSpace(eco) == "" {
		return "TRUE", "TRUE", nil
	}
	if _, urls, vendors, ok := EcosystemEvidence(eco); ok {
		// Match the registry host case-insensitively and tolerate a trailing
		// slash or path suffix (e.g. "https://pypi.org/project/Django") — an
		// exact "= ANY(urls)" drops those otherwise-valid advisories.
		patterns := make([]string, len(urls))
		for i, u := range urls {
			patterns[i] = strings.ToLower(u) + "%"
		}
		// The vendor is compared up to its first colon: OSV distribution rows
		// name it with the release, "Ubuntu:14.04:LTS" or "Debian:12".
		outer = `(LOWER(a."collectionURL") LIKE ANY($2::text[]) OR LOWER(split_part(a."vendor", ':', 1)) = ANY($3::text[]))`
		inner = `(LOWER(ai."collectionURL") LIKE ANY($2::text[]) OR LOWER(split_part(ai."vendor", ':', 1)) = ANY($3::text[]))`
		return outer, inner, []any{patterns, vendors}
	}
	outer = `LOWER(a."collectionURL") LIKE '%' || LOWER($2) || '%'`
	inner = `LOWER(ai."collectionURL") LIKE '%' || LOWER($2) || '%'`
	return outer, inner, []any{eco}
}

// pep503Runs collapses runs of separators per PEP 503 name normalisation.
var pep503Runs = regexp.MustCompile(`[-_.]+`)

// normalizePypiName applies PEP 503: lowercase and collapse any run of
// `.`/`_`/`-` to a single `-`, so "zope.interface" and "zope-interface" match.
func normalizePypiName(name string) string {
	return pep503Runs.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// nameMatchExpr builds the package-name predicate for CVEAffected under the
// given table alias. For pypi it PEP 503-normalises both sides ($1 must be the
// pre-normalised name); for every other ecosystem it keeps a plain case-fold.
func nameMatchExpr(alias string, pypi bool) string {
	col := fmt.Sprintf(`COALESCE(%s."packageName", %s.product)`, alias, alias)
	if pypi {
		return fmt.Sprintf(`REGEXP_REPLACE(LOWER(%s), '[-_.]+', '-', 'g') = $1`, col)
	}
	return fmt.Sprintf(`LOWER(%s) = LOWER($1)`, col)
}

// goModuleMatchExpr matches a Go module and the packages under it. Advisories
// name the affected package (cve.org files CVE-2026-56851 against
// golang.org/x/text/secure/precis) while an inventory names the module
// (golang.org/x/text), so an exact name never met. The prefix is a
// text_pattern_ops range ('/' to '0' is every name under "module/"), which
// CVEAffected_name_pattern_idx serves in a generic plan as well; a LIKE built
// from $1 does not, and the trigram index read 2m43s for 50 rows.
func goModuleMatchExpr(alias string) string {
	col := fmt.Sprintf(`LOWER(COALESCE(%s."packageName", %s.product))`, alias, alias)
	return fmt.Sprintf(`(%[1]s = LOWER($1) OR (%[1]s ~>=~ (LOWER($1) || '/') AND %[1]s ~<~ (LOWER($1) || '0')))`, col)
}

// distroNameExpr is the equality of nameMatchExpr as a range. For "=" the planner can take the trigram
// index, which has 5.7 million candidates for the 80,000 rows of "kernel"; a range has the btree only.
func distroNameExpr(alias string) string {
	col := fmt.Sprintf(`LOWER(COALESCE(%[1]s."packageName", %[1]s.product))`, alias)
	return fmt.Sprintf(`(%[1]s ~>=~ LOWER($1) AND %[1]s ~<=~ LOWER($1))`, col)
}

func matchVersionRange(ctx context.Context, q Querier, dep Dependency) ([]Match, map[string]affectedFacts, error) {
	if dep.Name == "" {
		return nil, nil, nil
	}

	// Ecosystem scoping. CVEAffected has no ecosystem column, so a name-only
	// match leaks across ecosystems (a pypi "foo" matching an npm "foo" advisory).
	// For a known ecosystem we constrain on the authoritative registry
	// collectionURL values + vendor names (EcosystemEvidence); empty ecosystem
	// stays name-only (unchanged contract for non-SCA callers); a non-empty but
	// unmapped ecosystem keeps the legacy substring gate so exotic ecosystems are
	// not silently dropped.
	outerEco, innerEco, ecoArgs := versionRangeEcoClauses(dep.Ecosystem)
	if dep.NativeOnly && strings.TrimSpace(dep.Ecosystem) == "" {
		outerEco, innerEco, ecoArgs = nativeOnlyClauses()
	}
	if rel := strings.TrimSpace(dep.Release); rel != "" && strings.TrimSpace(dep.Ecosystem) != "" {
		n := len(ecoArgs) + 2
		outerEco = fmt.Sprintf(`(%s) AND %s`, outerEco, releaseClause("a", n))
		innerEco = fmt.Sprintf(`(%s) AND %s`, innerEco, releaseClause("ai", n))
		ecoArgs = append(ecoArgs, strings.ToLower(rel))
	}
	pypi := CanonicalEcosystem(dep.Ecosystem) == "pypi"
	name := dep.Name
	if pypi {
		name = normalizePypiName(dep.Name)
	}
	nameA, nameAI := nameMatchExpr("a", pypi), nameMatchExpr("ai", pypi)
	if CanonicalEcosystem(dep.Ecosystem) == "go" {
		nameA, nameAI = goModuleMatchExpr("a"), goModuleMatchExpr("ai")
	}
	args := append([]any{name}, ecoArgs...)
	if strings.EqualFold(strings.TrimSpace(dep.Ecosystem), "github") {
		nameA, nameAI, outerEco, innerEco, args = githubClauses(dep)
	}
	// The inner subquery bounds the candidate set to versionRangeCVELimit
	// distinct CVEs, ordered by most-recent publish date so a package with more
	// advisories than the cap keeps the CVEs relevant to current versions rather
	// than the lexicographically-first (oldest) ones. GROUP BY (not DISTINCT)
	// lets us ORDER BY MAX(datePublished); a CVE's version rows are still whole
	// because the outer query re-selects all rows for the surviving cveIds.
	var rows pgx.Rows
	var err error
	if readsWhole(dep) {
		version := dep.Version
		if dep.Cpe != "" || dep.Purl != "" {
			version = "" // nothing is left out: a record that does not match can still contradict a match by CPE or purl
		}
		rows, err = ownRecords(ctx, q, version, distroNameExpr("a"), outerEco, args)
	} else {
		rows, err = q.Query(ctx, fmt.Sprintf(`
		SELECT a."cveId", a.uuid, a.source, v.status, v."versionType",
		       v.version, v."lessThan", v."lessThanOrEqual", v."isValidVersion", v.changes, COALESCE(a."vendor", ''), c.total::text
		FROM (
		    SELECT ai."cveId", COUNT(*) OVER () AS total FROM "CVEAffected" ai
		    JOIN "CVEMetadata" cmi ON cmi."cveId" = ai."cveId" AND cmi.source = ai.source
		    WHERE %s
		      AND (%s)
		      AND UPPER(COALESCE(cmi.state, 'PUBLISHED')) NOT IN ('REJECTED', 'WITHDRAWN')
		      AND %s
		    GROUP BY ai."cveId"
		    ORDER BY MAX(cmi."datePublished") DESC NULLS LAST
		    LIMIT %d
		) c
		JOIN "CVEAffected" a ON a."cveId" = c."cveId"
		JOIN "CVEMetadata" cm ON cm."cveId" = a."cveId" AND cm.source = a.source
		JOIN "CVEAffectedVersion" v ON v."affectedId" = a.uuid
		WHERE %s
		  AND (%s)
		  AND UPPER(COALESCE(cm.state, 'PUBLISHED')) NOT IN ('REJECTED', 'WITHDRAWN')
		  AND %s
		ORDER BY a."cveId", a.uuid`,
			nameAI, innerEco, notWithdrawnSQL(`ai."cveId"`), versionRangeCVELimit,
			nameA, outerEco, notWithdrawnSQL(`a."cveId"`)),
			args...,
		)
	}
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	perCve := map[string]*cveData{}
	var cveOrder []string
	facts := map[string]affectedFacts{}
	rpmRel := rpmRelease(dep.Ecosystem, dep.Release, dep.Version)

	total := ""
	for rows.Next() {
		var cveID, affectedID, source, status, vendor string
		var versionType, versionValue, lessThan, lessThanOrEqual, changesRaw *string
		var isValidVersion *bool
		if err := rows.Scan(&cveID, &affectedID, &source, &status, &versionType,
			&versionValue, &lessThan, &lessThanOrEqual, &isValidVersion, &changesRaw, &vendor, &total); err != nil {
			continue
		}
		// Skip rows the normaliser marked invalid (before recording any fact).
		// Defensive only in practice: the go-processor importer
		// (vdb-manager/.../internal/version/parser.go) always writes Valid=true
		// (unrecoverable inputs collapse to the "*" sentinel, not an invalid
		// flag), so this guards against legacy/other importers rather than the
		// main pipeline. It does NOT drop django versions.
		if isValidVersion != nil && !*isValidVersion {
			continue
		}

		vt := derefStr(versionType)
		if vt == "" {
			vt = dep.Ecosystem
		}
		row := affRow{
			status:          strings.ToLower(strings.TrimSpace(status)),
			src:             source,
			versionType:     vt,
			version:         derefStr(versionValue),
			lessThan:        derefStr(lessThan),
			lessThanOrEqual: derefStr(lessThanOrEqual),
			changes:         parseChanges(changesRaw),
		}
		row.version, row.lessThan, row.lessThanOrEqual = ver.Bounds(row.version, row.lessThan, row.lessThanOrEqual)
		row.lessThan, row.lessThanOrEqual, _ = ver.PastList(dep.Ecosystem, row.versionType, installedFor(dep.Ecosystem, dep.Version, row), row.lessThan, row.lessThanOrEqual)

		// Record facts from every AFFECTED row (matched or not) for suppression.
		if row.status == "affected" {
			f := facts[cveID]
			if rowIsWildcard(row) || rowIsZeroPlaceholder(row) {
				f.hasWildcard = true
				if rowIsOpenRange(row) {
					f.hasOpenRange = true
					// "0" is the start of a range in commits too, when the type says so.
					if ver.IsCommitHash("npm", row.version) || strings.EqualFold(row.versionType, "git") {
						f.openCommits = append(f.openCommits, commitStart(row, affectedID))
					} else {
						f.openVersion = true
					}
				} else if rowIsWildcard(row) {
					f.bareWildcard = true
				}
				if fixedInACommit(row) {
					f.endedCommits = append(f.endedCommits, commitStart(row, affectedID))
				}
			} else if rowEndsAtCommit(row, dep.Ecosystem) {
				if row.lessThan != "" || row.lessThanOrEqual != "" {
					f.endedCommits = append(f.endedCommits, commitStart(row, affectedID))
				}
			} else if endsUnread(row) {
				if !beginsAfter(row, installedFor(dep.Ecosystem, dep.Version, row), dep.Ecosystem) {
					f.unreadEnds = append(f.unreadEnds, row.version)
				}
			} else if row.version != "" || row.lessThan != "" || row.lessThanOrEqual != "" {
				f.hasSpecific = true
				if row.lessThan != "" || row.lessThanOrEqual != "" {
					f.hasBounded = true
					f.ranges = append(f.ranges, factRange{lower: row.version, lt: row.lessThan, lte: row.lessThanOrEqual, vt: row.versionType, src: source})
				}
			}
			facts[cveID] = f
		}

		// Not before the facts: the row still says that the CVE has a fix, so an
		// "every version" row beside it stays without effect.
		if otherRPMRelease(rpmRel, row.version, row.lessThan, row.lessThanOrEqual) {
			continue
		}
		cd := perCve[cveID]
		if cd == nil {
			cd = &cveData{source: source, products: map[string][]affRow{}}
			perCve[cveID] = cd
			cveOrder = append(cveOrder, cveID)
		}
		cd.tagged = cd.tagged || strings.Contains(vendor, ":")
		if _, ok := cd.products[affectedID]; !ok {
			cd.productOrder = append(cd.productOrder, affectedID)
		}
		cd.products[affectedID] = append(cd.products[affectedID], row)
	}
	// pgx reports a statement timeout or a cancelled context here, not from
	// Query. Unchecked, a lookup that ran out of time read as a package with
	// no vulnerabilities.
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	if n, _ := strconv.Atoi(total); n > versionRangeCVELimit {
		left := n - versionRangeCVELimit
		log.Printf("[match] %s %s: %d of %d vulnerabilities were not checked (limit %d)", dep.Ecosystem, dep.Key, left, n, versionRangeCVELimit)
		if dep.Unchecked != nil {
			*dep.Unchecked = max(*dep.Unchecked, left)
		}
	}

	var matches []Match
	for _, cveID := range cveOrder {
		cd := perCve[cveID]
		dropSupersededZeroRows(cd)
		dropEnvelopeFill(cd, dep.Version, dep.Ecosystem)
		verdict, method, rangeStr := evaluateCVE(dep.Version, dep.Ecosystem, cd)
		if v, ok := namesTag(cd, dep.tag); ok && verdict != cveSpecific {
			verdict, method, rangeStr = cveSpecific, exactMethod(v), "="+v
		}
		if verdict == cveDrop {
			continue
		}
		src := cd.source
		if src == "" {
			src = "CVEAffected"
		}
		m := Match{CveID: cveID, Source: src, Method: method, VulnerableRange: rangeStr, tagged: cd.tagged, ranges: facts[cveID].ranges}
		switch verdict {
		case cveSpecific:
			m.isSpecific = true
		case cveWildcard:
			m.isWildcard = true
		case cveUnknown:
			m.isCoarse = true
		}
		matches = append(matches, m)
	}
	return matches, facts, nil
}

// cveVerdict is the combined per-CVE outcome across its products.
type cveVerdict int

const (
	cveDrop     cveVerdict = iota // every product with data agrees: unaffected
	cveUnknown                    // inconclusive — kept conservatively (coarse)
	cveWildcard                   // affected via "*" (all versions)
	cveSpecific                   // affected via an exact/range/segment match
)

// evaluateCVE folds the per-product verdicts into one CVE verdict, mirroring
// vdb-api's discoverCvesForPurl rule: any affected product wins; a CVE is
// dropped only when every product with version data decisively agrees the
// installed version is unaffected; inconclusive data is kept (as coarse).
func evaluateCVE(installed, eco string, cd *cveData) (cveVerdict, string, string) {
	var specificMethod, specificRange string
	haveSpecific, haveWildcard, sawUnaffected, sawNone := false, false, false, false

	for _, pid := range cd.productOrder {
		pv, method, rng := evaluateProduct(installed, eco, cd.products[pid])
		switch pv {
		case prodSpecific:
			if !haveSpecific {
				haveSpecific, specificMethod, specificRange = true, method, rng
			}
		case prodWildcard:
			haveWildcard = true
		case prodUnaffected:
			sawUnaffected = true
		case prodNone:
			sawNone = true
		}
	}

	switch {
	case haveSpecific:
		return cveSpecific, specificMethod, specificRange
	case haveWildcard:
		return cveWildcard, "version-range:wildcard", "*"
	case sawUnaffected && !sawNone:
		return cveDrop, "", ""
	default:
		return cveUnknown, "version-range:unknown", ""
	}
}

// endsBefore reports whether the bound a is known to be below the bound b.
func endsBefore(eco, versionType, a, b string) bool {
	cmp, ok := ver.Compare(eco, versionType, a, b)
	return ok && cmp < 0
}

func isCommitLike(v string) bool { return ver.IsCommitLike(v) }

// namesAVersion reports whether a row without bounds names one version that can be compared
// with the installed one. "< 1.5.0", "n/a", a commit, and the 0 that stands for "from the
// beginning" (rowIsZeroPlaceholder) do not, and say nothing about the installed version.
func namesAVersion(r affRow, installed, eco string) bool {
	v := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(r.version), "="))
	if v == "" || isZeroVer(v) || strings.ContainsAny(v, "<>=,|* \t") || !strings.ContainsAny(v, "0123456789") || isCommitLike(v) || strings.EqualFold(r.versionType, "git") {
		return false
	}
	_, ok := ver.Compare(eco, r.versionType, installed, v)
	return ok
}

// startsAfter reports whether r is a range without an end that is known to start after
// the installed version. A start that cannot be compared, a commit among them, is not.
func startsAfter(r affRow, installed, eco string) bool {
	return rowIsOpenRange(r) && beginsAfter(r, installed, eco)
}

// beginsAfter is startsAfter for a range with any end.
func beginsAfter(r affRow, installed, eco string) bool {
	if ver.NamesNoStart(r.version) || isZeroVer(r.version) || isCommitLike(r.version) || strings.EqualFold(r.versionType, "git") {
		return false
	}
	in, ok := ver.Within(eco, r.versionType, installed, r.version, "", "")
	return ok && !in
}

// prodVerdict is the outcome for one CVEAffected product (affectedId).
type prodVerdict int

const (
	prodNone       prodVerdict = iota // had data, installed matched nothing
	prodUnaffected                    // installed decisively unaffected
	prodWildcard                      // affected via "*"
	prodSpecific                      // affected via exact/range/segment
)

// evaluateProduct applies the CVE 5.1 precedence to one product's rows:
// exact-unaffected > exact-affected > range-unaffected > range-affected >
// wildcard-affected > before the start of an open range > none.
func evaluateProduct(installed, eco string, rows []affRow) (prodVerdict, string, string) {
	var exactAffMethod, exactAffRange string
	var rangeAffMethod, rangeAffRange, rangeAffUpper string
	haveExactUnaff, haveExactAff := false, false
	haveRangeUnaff, haveRangeAff := false, false
	haveWildcardAff := false
	beforeStart, unreadable := false, false

	for _, r := range rows {
		installed := installedFor(eco, installed, r)
		// "Unaffected from X on, never regressed" (a concrete start, lessThan "*"):
		// the installed version is decisively unaffected when it is at or past X.
		// A distribution that rules a CVE out for its package says exactly this
		// (the Arch Security Tracker's "Not affected"); without it the row matched
		// no installed version but the one it names and the CVE read as inconclusive.
		if r.status == "unaffected" && rowIsOpenRange(r) {
			if cmp, ok := ver.Compare(eco, r.versionType, installed, r.version); ok && cmp >= 0 {
				haveRangeUnaff = true
			}
			continue
		}
		if rowIsWildcard(r) {
			switch {
			case r.status != "affected":
			case startsAfter(r, installed, eco):
				beforeStart = true
			default:
				haveWildcardAff = true
			}
			continue
		}
		isRange := r.lessThan != "" || r.lessThanOrEqual != ""

		if !isRange {
			// Exact entry (version only).
			if r.version == "" || !exactMatches(installed, r.versionType, r.version) {
				unreadable = unreadable || r.status == "affected" && !namesAVersion(r, installed, eco)
				continue
			}
			switch r.status {
			case "unaffected":
				haveExactUnaff = true
			case "affected":
				if !haveExactAff {
					haveExactAff = true
					exactAffMethod = exactMethod(r.version)
					exactAffRange = "=" + r.version
				}
			}
			continue
		}

		// Range entry: lower bound = version (zero ⇒ unbounded), gated.
		lower := r.version
		if isZeroVer(lower) {
			lower = ""
		}
		lt, lte := r.lessThan, r.lessThanOrEqual
		if line, ok := ver.LineStart(cmp.Or(lt, lte)); ok && r.status == "unaffected" && (lt != "" || !ver.IsSegmentWildcard(lte)) {
			lt, lte = line, "" // "unaffected before 8.x" says nothing about 8.5
		}
		inRange, readable := ver.Within(eco, r.versionType, installed, lower, lt, lte)
		if !inRange {
			if r.status == "affected" {
				unreadable = unreadable || !readable
				// The end is not read, so the only certain answer is that the range starts later.
				beforeStart = beforeStart || endsUnread(r) && beginsAfter(r, installed, eco)
			}
			continue
		}
		switch effectiveRowStatus(installed, eco, r) {
		case "unaffected":
			// Without a start nobody knows what the row clears.
			haveRangeUnaff = haveRangeUnaff || lower == "" || !ver.NamesNoStart(lower)
		case "affected":
			// Of several ranges that hold the installed version, the one that ends first
			// names the fix of its own branch.
			if upper := r.lessThan + r.lessThanOrEqual; !haveRangeAff || endsBefore(eco, r.versionType, upper, rangeAffUpper) {
				haveRangeAff, rangeAffUpper = true, upper
				if r.lessThan != "" {
					rangeAffMethod = "version-range:lessThan"
				} else {
					rangeAffMethod = "version-range:lessThanOrEqual"
				}
				rangeAffRange = buildRangeString(ptrOrNil(r.version), ptrOrNil(r.lessThan), ptrOrNil(r.lessThanOrEqual))
			}
		}
	}

	switch {
	case haveExactUnaff:
		return prodUnaffected, "", ""
	case haveExactAff:
		return prodSpecific, exactAffMethod, exactAffRange
	case haveRangeUnaff:
		return prodUnaffected, "", ""
	case haveRangeAff:
		return prodSpecific, rangeAffMethod, rangeAffRange
	case haveWildcardAff:
		return prodWildcard, "version-range:wildcard", "*"
	case beforeStart && !unreadable:
		// Below every match: a version before the start of one range can be inside another.
		return prodUnaffected, "", ""
	default:
		return prodNone, "", ""
	}
}

// rowIsWildcard reports whether a row encodes an "all versions" signal.
// rowIsZeroPlaceholder reports an affected row that says only "from the beginning":
// an exact version 0 with no bound. CVE 5 sources write it for "introduced 0" when
// the fix is unknown or unstated, and no release is version 0. It is the same claim as
// an open range, not a specific version, so it must not count as the specific
// evidence that discards an alias group's real open-ended range: a bare `0` from
// cve.org used to suppress `introduced 0, never fixed` from OSV/GitHub for the same
// advisory, and the vulnerable version went unreported.
func rowIsZeroPlaceholder(r affRow) bool {
	if r.lessThan != "" || r.lessThanOrEqual != "" {
		return false
	}
	switch strings.TrimSpace(r.version) {
	case "0", "0.0", "0.0.0", "0.0.0.0":
		return true
	}
	return false
}

// commitBound finds a comparator with a commit, as in "< bbed8d28354e...".
var commitBound = regexp.MustCompile(`[<>=] *([0-9a-fA-F]{40}|[0-9a-fA-F]{64})([ ,]|$)`)

// rowEndsAtCommit reports a range that ends at a commit, or an exact commit where the
// ecosystem has version numbers. It says nothing about releases, so it is no evidence that one
// was fixed.
func rowEndsAtCommit(r affRow, eco string) bool {
	if r.lessThan == "" && r.lessThanOrEqual == "" {
		return ver.IsCommitHash(eco, r.version) || commitBound.MatchString(r.version)
	}
	// A commit has no order in any ecosystem, so any registry's name will do here.
	return ver.IsCommitHash("npm", r.lessThan+r.lessThanOrEqual)
}

// endsUnread reports a range whose end names no version (ver.Unread).
func endsUnread(r affRow) bool {
	end := strings.TrimSpace(r.lessThan)
	if end == "" {
		end = strings.TrimSpace(r.lessThanOrEqual)
	}
	return ver.Unread(end)
}

// commitStart names where a range in commits starts. A commit belongs to one repository, but every
// repository has a "0": that one counts within its own entry of the record.
func commitStart(r affRow, affectedID string) string {
	if ver.IsCommitHash("npm", r.version) {
		return strings.ToLower(r.version)
	}
	return affectedID + " " + r.version
}

// fixedInACommit reports an open range whose status changes to unaffected at a commit, which is how
// a CVE record writes the fix of each branch. A change back to affected leaves the range open.
func fixedInACommit(r affRow) bool {
	fixed := false
	for _, c := range r.changes {
		if !strings.EqualFold(c.status, "unaffected") {
			return false
		}
		fixed = fixed || ver.IsCommitHash("npm", c.at)
	}
	return fixed
}

// rowIsOpenRange reports "introduced X, never fixed": a concrete start with lessThan "*".
// A bare "*" version is a different, weaker claim (every version, no start stated).
func rowIsOpenRange(r affRow) bool {
	return ver.IsFullWildcard(r.lessThan) && r.version != "" && !ver.IsFullWildcard(r.version)
}

func rowIsWildcard(r affRow) bool {
	return ver.IsFullWildcard(r.version) ||
		ver.IsFullWildcard(r.lessThan) ||
		ver.IsFullWildcard(r.lessThanOrEqual)
}

// exactMatches reports whether installed satisfies an exact / segment-wildcard
// affected version, falling back to string equality when unparseable.
func exactMatches(installed, versionType, version string) bool {
	if m, isSeg := ver.MatchSegmentWildcard(installed, version); isSeg {
		return m
	}
	if cmp, ok := ver.Compare("", versionType, installed, version); ok {
		return cmp == 0
	}
	return installed == version
}

func exactMethod(version string) string {
	if ver.IsSegmentWildcard(version) {
		return "version-range:segwild"
	}
	return "version-range:exact"
}

// effectiveRowStatus applies CVE 5.1 changes[]: the status of the latest change
// whose At is <= installed wins; otherwise the row's own status.
func effectiveRowStatus(installed, eco string, r affRow) string {
	result := r.status
	bestAt := ""
	for _, ch := range r.changes {
		cmp, ok := ver.Compare(eco, r.versionType, installed, ch.at)
		if !ok || cmp < 0 {
			continue
		}
		st := strings.ToLower(strings.TrimSpace(ch.status))
		if st != "affected" && st != "unaffected" {
			continue
		}
		if bestAt == "" {
			bestAt, result = ch.at, st
			continue
		}
		if c2, ok2 := ver.Compare(eco, r.versionType, ch.at, bestAt); ok2 && c2 > 0 {
			bestAt, result = ch.at, st
		}
	}
	return result
}

// isZeroVer reports whether s is an all-zero version ("0", "0.0.0") — treated as
// an unbounded lower bound so prereleases of 0 are included.
func isZeroVer(s string) bool {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if s == "" {
		return false
	}
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '+' }) {
		for _, c := range p {
			if c != '0' {
				return false
			}
		}
	}
	return true
}

func buildRangeString(versionValue, lessThan, lessThanOrEqual *string) string {
	parts := []string{}
	if versionValue != nil && *versionValue != "" && !ver.IsFullWildcard(*versionValue) && !isZeroVer(*versionValue) {
		parts = append(parts, ">="+*versionValue)
	}
	if lessThan != nil && *lessThan != "" {
		parts = append(parts, "<"+*lessThan)
	}
	if lessThanOrEqual != nil && *lessThanOrEqual != "" {
		parts = append(parts, "<="+*lessThanOrEqual)
	}
	return strings.Join(parts, ", ")
}

func ptrOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func derefStr(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// parseChanges decodes the CVEAffectedVersion.changes JSON text column
// (CVE 5.1 [{at, status}] steps). Junk yields nil.
func parseChanges(raw *string) []verChange {
	if raw == nil || strings.TrimSpace(*raw) == "" {
		return nil
	}
	var arr []map[string]any
	if json.Unmarshal([]byte(*raw), &arr) != nil {
		return nil
	}
	var out []verChange
	for _, m := range arr {
		at, _ := m["at"].(string)
		status, _ := m["status"].(string)
		if at == "" || status == "" {
			continue
		}
		out = append(out, verChange{at: at, status: status})
	}
	return out
}
