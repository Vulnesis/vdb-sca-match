package match

import (
	"cmp"
	"context"
	"slices"
	"strings"

	ver "github.com/Vulnesis/vdb-sca-match/version"
)

// coarseMethodTokens are method labels whose evidence carries no usable version
// math. When a CVE's alias group has specific version evidence these tokens are
// stripped from a surviving (specific) match, and a match with ONLY these tokens
// is dropped entirely.
var coarseMethodTokens = map[string]struct{}{
	"cpe":                    {},
	"purl:coarse":            {},
	"version-range:wildcard": {},
	"version-range:unknown":  {},
}

// resolveAliasGroups maps each input cveId to a canonical group root such that
// aliased ids (via the CVEAlias table) share a root. One batched query plus an
// in-memory union-find over the input set — a non-matched bridge node cannot
// contribute package evidence we'd miss, so depth-1 is sufficient at match scale.
// It also returns the pairs that were joined.
func resolveAliasGroups(ctx context.Context, q Querier, cveIds []string) (map[string]string, [][2]string, error) {
	uf := newUnionFind(cveIds)
	if len(cveIds) == 0 {
		return uf.roots(), nil, nil
	}

	// Both ends, because only such a pair joins two of the ids. Some advisories have
	// hundreds of thousands of aliases, and reading them all runs out of time.
	rows, err := q.Query(ctx, `
		SELECT "primaryCveId", "aliasCveId"
		FROM "CVEAlias"
		WHERE "primaryCveId" = ANY($1) AND "aliasCveId" = ANY($1)`,
		cveIds,
	)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()

	var pairs [][2]string
	for rows.Next() {
		var primary, alias string
		if err := rows.Scan(&primary, &alias); err != nil {
			continue
		}
		if uf.has(primary) && uf.has(alias) {
			uf.union(primary, alias)
			pairs = append(pairs, [2]string{primary, alias})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	return uf.roots(), pairs, nil
}

// openDecisions returns the ids of the groups in which one record's range speaks for another record:
// it closes an end that is not read, or shows a gap between branches. Few packages have any.
func openDecisions(seen map[string]Match, facts map[string]affectedFacts, groupOf map[string]string, installed, eco string) []string {
	open := map[string]bool{}
	for id := range seen {
		if f := facts[id]; staysOpen(f.unreadEnds, f.ranges, eco) {
			open[groupOf[id]] = true
		}
	}
	for _, id := range finerBranches(seen, facts, groupOf, installed, eco) {
		open[groupOf[id]] = true
	}
	var ids []string
	for id, g := range groupOf {
		if open[g] {
			ids = append(ids, id)
		}
	}
	return ids
}

// sameVulnerability groups the ids more strictly than resolveAliasGroups: no group names two CVEs.
// A bulletin that names several joins nothing (BDU:2023-02369 stands for ten of Juniper's), and a
// group that still names two falls apart into single ids. A record can name a CVE that is not among
// the ids, so the names are read from the alias table.
func sameVulnerability(ctx context.Context, q Querier, ids []string, pairs [][2]string) (map[string]string, error) {
	var records []string
	for _, id := range ids {
		if !isCVE(id) {
			records = append(records, id)
		}
	}
	names := map[string][2]string{} // the first and the last CVE that a record names
	if len(records) > 0 {
		rows, err := q.Query(ctx, `
			SELECT r.id, min(n.cve), max(n.cve)
			FROM unnest($1::text[]) AS r(id)
			CROSS JOIN LATERAL (
				SELECT "aliasCveId" AS cve FROM "CVEAlias" WHERE "primaryCveId" = r.id AND "aliasCveId" LIKE 'CVE-%'
				UNION ALL
				SELECT "primaryCveId" FROM "CVEAlias" WHERE "aliasCveId" = r.id AND "primaryCveId" LIKE 'CVE-%') n
			GROUP BY r.id`, records)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var id, first, last string
			if err := rows.Scan(&id, &first, &last); err != nil {
				return nil, err
			}
			names[id] = [2]string{first, last}
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}

	bulletin := func(id string) bool { return names[id][0] != names[id][1] }
	uf := newUnionFind(ids)
	for _, p := range pairs {
		if uf.has(p[0]) && uf.has(p[1]) && !bulletin(p[0]) && !bulletin(p[1]) {
			uf.union(p[0], p[1])
		}
	}
	sameOf := uf.roots()
	cveOf, several := map[string]string{}, map[string]bool{}
	for id, g := range sameOf {
		cve := names[id][0]
		if isCVE(id) {
			cve = id
		}
		if cve == "" || bulletin(id) {
			continue
		}
		several[g] = several[g] || cveOf[g] != "" && cveOf[g] != cve
		cveOf[g] = cve
	}
	for id, g := range sameOf {
		if several[g] {
			sameOf[id] = id
		}
	}
	return sameOf, nil
}

func isCVE(id string) bool {
	return strings.HasPrefix(id, "CVE-")
}

// applyWildcardSuppression deletes wildcard/coarse-only matches in any alias
// group that has specific affected-version evidence (collated from facts across
// the group). Matches that have specific evidence of their own are kept, with
// their coarse method tokens stripped. Groups with no specific evidence anywhere
// are left untouched (Rule 2 — a genuine all-versions "*" stays valid).
func applyWildcardSuppression(seen map[string]Match, facts map[string]affectedFacts, groupOf, sameOf map[string]string, eco string) {
	groupKey := func(id string) string {
		if groupOf != nil {
			if g, ok := groupOf[id]; ok {
				return g
			}
		}
		return id // fail-soft: singleton group
	}

	// Aggregate specific evidence per group from ALL facts (including cveIds that
	// produced a fact but no surviving match — e.g. a specific range the
	// installed version sits above).
	//
	// What counts as specific depends on what the wildcard is. A bounded range says the
	// package was fixed, which contradicts any "all versions" claim. An enumerated exact
	// version does too, EXCEPT next to an open-ended "introduced X, never fixed" range:
	// OSV lists the affected releases beside that range as `versions`, so they are the
	// range spelled out. Treating them as contradicting it hid whole-package malware
	// (MAL-2025-653 eslint-v9) from every install that was not one of the listed releases.
	groupBounded := map[string]bool{}
	groupAnySpecific := map[string]bool{}
	groupOpenRange := map[string]bool{}
	sameRanges := map[string][]factRange{} // with an end that names a version; a commit places no version
	group := map[string]affectedFacts{}
	for cveID, f := range facts {
		g := groupKey(cveID)
		if f.hasBounded {
			groupBounded[g] = true
			s := cmp.Or(sameOf[cveID], cveID)
			sameRanges[s] = append(sameRanges[s], f.ranges...)
		}
		if f.hasSpecific {
			groupAnySpecific[g] = true
		}
		if f.hasOpenRange {
			groupOpenRange[g] = true
		}
		sum := group[g]
		sum.openVersion = sum.openVersion || f.openVersion
		sum.bareWildcard = sum.bareWildcard || f.bareWildcard
		sum.openCommits = append(sum.openCommits, f.openCommits...)
		sum.endedCommits = append(sum.endedCommits, f.endedCommits...)
		group[g] = sum
	}
	// OSS-Fuzz writes "from commit A, never fixed" beside "from A to the fix B", with the affected
	// releases listed (OSV-2021-955, ujson). The range with the fix takes the "never fixed" back, and a "*"
	// without a start. Another repository's range starts at another commit and takes no "never fixed" back.
	// With no release named anywhere, the installed one cannot be placed: the match stays, as unknown.
	groupCommitsOnly := map[string]bool{}
	for g, sum := range group {
		fixed := len(sum.endedCommits) > 0 && !sum.openVersion && (sum.bareWildcard || len(sum.openCommits) > 0)
		for _, start := range sum.openCommits {
			fixed = fixed && slices.Contains(sum.endedCommits, start)
		}
		if fixed {
			groupCommitsOnly[g] = !groupAnySpecific[g]
			groupBounded[g] = true
		}
	}
	groupHasSpecific := map[string]bool{}
	for g := range groupAnySpecific {
		groupHasSpecific[g] = groupBounded[g] || !groupOpenRange[g]
	}

	for cveID, m := range seen {
		// An ecosystem's own advisory database is the authority on whether a fix exists
		// for it: RustSec writes "introduced 0, no patched version" for rsa's Marvin
		// attack, while GitHub and cve.org record only the "<= 0.9.6" seen at report time.
		// The aggregator's bound does not retract the ecosystem's statement.
		neverFixed := m.isWildcard && ecosystemAuthoritative(cveID) && facts[cveID].hasOpenRange
		if groupCommitsOnly[groupKey(cveID)] && m.isWildcard && !m.isSpecific && !neverFixed {
			seen[cveID] = undecided(m)
			continue
		}
		if !groupHasSpecific[groupKey(cveID)] {
			continue // Rule 2 — nothing specific in this group; keep as-is
		}
		if m.isSpecific {
			m.Method = stripCoarseMethods(m.Method)
			seen[cveID] = m
			continue
		}
		if neverFixed {
			continue
		}
		if staysOpen(facts[cveID].unreadEnds, sameRanges[cmp.Or(sameOf[cveID], cveID)], eco) {
			seen[cveID] = undecided(m)
			continue
		}
		// Wildcard/coarse-only evidence in a group that has specifics → false
		// positive. Discard.
		delete(seen, cveID)
	}
}

// staysOpen reports a range with an unread end that no readable end of the same vulnerability closes.
// "Fixed in 8.13.15" is another branch than "from 8.14.0", and so is "from 20.2 before 20.2R3": a
// range closes the one whose start it holds.
func staysOpen(starts []string, ranges []factRange, eco string) bool {
	return slices.ContainsFunc(starts, func(start string) bool {
		return !slices.ContainsFunc(ranges, func(r factRange) bool {
			if ver.NamesNoStart(start) || isZeroVer(start) {
				return true
			}
			lower := r.lower
			if ver.NamesNoStart(lower) || isZeroVer(lower) {
				lower = ""
			}
			holds, ok := ver.Within(eco, r.vt, start, lower, cmp.Or(r.lt, r.lte), "")
			return holds && ok
		})
	})
}

// Range is a range beside an unread one: Before is outside it, UpTo inside. VersionType may be empty.
type Range struct{ VersionType, Start, Before, UpTo string }

// StaysOpen is the rule of this package for others: whether a range from start with an end that nobody
// can read stays open beside other ranges of the same vulnerability in the same registry. A range that
// holds the start closes it, but one that ends at the start (UpTo) does not. A range closes nothing when
// it has no end, "*", a commit or an end that nobody can read. A list of versions is such an end until
// ver.PastList has read it.
func StaysOpen(ecosystem, start string, beside []Range) bool {
	ranges := make([]factRange, 0, len(beside))
	for _, r := range beside {
		end := strings.TrimSpace(cmp.Or(r.Before, r.UpTo))
		if end == "" || end == "*" || ver.Unread(end) || ver.IsCommitHash("npm", end) { // a commit has no order in any ecosystem
			continue
		}
		ranges = append(ranges, factRange{lower: r.Start, lt: r.Before, lte: r.UpTo, vt: r.VersionType})
	}
	return staysOpen([]string{start}, ranges, ecosystem)
}

// undecided turns "all versions" into "unknown".
func undecided(m Match) Match {
	if m.isWildcard {
		m.Method = strings.Replace(m.Method, "version-range:wildcard", "version-range:unknown", 1)
		m.VulnerableRange, m.isWildcard, m.isCoarse = "", false, true
	}
	return m
}

// stripCoarseMethods removes coarse tokens from a comma-separated method list,
// preserving order and any specific tokens.
func stripCoarseMethods(method string) string {
	if method == "" {
		return ""
	}
	parts := strings.Split(method, ",")
	kept := parts[:0]
	for _, p := range parts {
		if _, coarse := coarseMethodTokens[p]; coarse {
			continue
		}
		kept = append(kept, p)
	}
	return strings.Join(kept, ",")
}

// unionKeys returns the union of the keys of seen and facts.
func unionKeys(seen map[string]Match, facts map[string]affectedFacts) []string {
	set := make(map[string]struct{}, len(seen)+len(facts))
	for id := range seen {
		set[id] = struct{}{}
	}
	for id := range facts {
		set[id] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	return out
}

// ── union-find ───────────────────────────────────────────────────────────────

type unionFind struct {
	parent map[string]string
}

func newUnionFind(ids []string) *unionFind {
	parent := make(map[string]string, len(ids))
	for _, id := range ids {
		parent[id] = id
	}
	return &unionFind{parent: parent}
}

func (u *unionFind) has(id string) bool {
	_, ok := u.parent[id]
	return ok
}

func (u *unionFind) find(id string) string {
	root := id
	for u.parent[root] != root {
		root = u.parent[root]
	}
	// path compression
	for u.parent[id] != root {
		u.parent[id], id = root, u.parent[id]
	}
	return root
}

func (u *unionFind) union(a, b string) {
	ra, rb := u.find(a), u.find(b)
	if ra != rb {
		u.parent[ra] = rb
	}
}

func (u *unionFind) roots() map[string]string {
	out := make(map[string]string, len(u.parent))
	for id := range u.parent {
		out[id] = u.find(id)
	}
	return out
}

// ecosystemAuthoritative reports an advisory id issued by the package ecosystem's own
// vulnerability database, whose "never fixed" outranks an aggregator's bounded range.
func ecosystemAuthoritative(id string) bool {
	u := strings.ToUpper(strings.TrimSpace(id))
	return strings.HasPrefix(u, "RUSTSEC-") || strings.HasPrefix(u, "GO-")
}
