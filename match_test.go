package match

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/Vulnesis/vdb-sca-match/parse"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// ── fake Querier / Rows ─────────────────────────────────────────────────────
// A reflection-free stand-in for *pgxpool.Pool. It routes each query to a
// canned row set by table name and decodes into the dest pointer types the
// engine actually uses (*string, **string, **bool). It does NOT validate SQL —
// column-name correctness is verified by review + integration tests.

type fakeRows struct {
	rows [][]any
	idx  int
	err  error
}

func (r *fakeRows) Next() bool {
	if r.idx < len(r.rows) {
		r.idx++
		return true
	}
	return false
}

func (r *fakeRows) Scan(dest ...any) error {
	row := r.rows[r.idx-1]
	for i, d := range dest {
		var v any
		if i < len(row) {
			v = row[i]
		}
		switch p := d.(type) {
		case *string:
			if v == nil {
				*p = ""
			} else {
				*p = v.(string)
			}
		case **string:
			if v == nil {
				*p = nil
			} else {
				s := v.(string)
				*p = &s
			}
		case *bool: // the first read of ownRecords: every record can hold the version
			*p = true
		case **bool:
			if v == nil {
				*p = nil
			} else {
				b := v.(bool)
				*p = &b
			}
		default:
			return fmt.Errorf("fakeRows: unsupported dest type %T", d)
		}
	}
	return nil
}

func (r *fakeRows) Close()                                       {}
func (r *fakeRows) Err() error                                   { return r.err }
func (r *fakeRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *fakeRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *fakeRows) Values() ([]any, error)                       { return nil, nil }
func (r *fakeRows) RawValues() [][]byte                          { return nil }
func (r *fakeRows) Conn() *pgx.Conn                              { return nil }

type fakeQuerier struct {
	versionRange [][]any
	purl         [][]any
	cpeAffected  [][]any
	cpeMetadata  [][]any
	crit         [][]any
	alias        [][]any
	queries      []string
	// versionRangeErr is what the version-range rows report from Err, as pgx
	// does for a statement timeout.
	versionRangeErr error
}

func (f *fakeQuerier) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	f.queries = append(f.queries, sql)
	switch {
	case strings.Contains(sql, "CVEAffectedVersion"):
		return &fakeRows{rows: f.versionRange, err: f.versionRangeErr}, nil
	case strings.Contains(sql, "PackageVersionCVE"):
		return &fakeRows{rows: f.purl}, nil
	case strings.Contains(sql, "CritRecord"):
		return &fakeRows{rows: f.crit}, nil
	case strings.Contains(sql, "LATERAL") && strings.Contains(sql, "CVEAlias"):
		names := map[string][]string{}
		for _, r := range f.alias {
			for _, p := range [][2]string{{r[0].(string), r[1].(string)}, {r[1].(string), r[0].(string)}} {
				if !isCVE(p[0]) && isCVE(p[1]) {
					names[p[0]] = append(names[p[0]], p[1])
				}
			}
		}
		var rows [][]any
		for id, cves := range names {
			rows = append(rows, []any{id, slices.Min(cves), slices.Max(cves)})
		}
		return &fakeRows{rows: rows}, nil
	case strings.Contains(sql, "CVEAlias"):
		return &fakeRows{rows: f.alias}, nil
	case strings.Contains(sql, "CVEAffected"):
		return &fakeRows{rows: f.cpeAffected}, nil
	case strings.Contains(sql, "CVEMetadata"):
		return &fakeRows{rows: f.cpeMetadata}, nil
	}
	return &fakeRows{}, nil
}

type errRow struct{}

func (errRow) Scan(_ ...any) error { return fmt.Errorf("not implemented") }

func (f *fakeQuerier) QueryRow(_ context.Context, _ string, _ ...any) pgx.Row { return errRow{} }

// ── tests ───────────────────────────────────────────────────────────────────

func methodsByCve(ms []Match) map[string]Match {
	out := map[string]Match{}
	for _, m := range ms {
		out[m.CveID] = m
	}
	return out
}

// A CVE reached by version-range + purl + crit must fold all methods into one
// Match, keeping the version-range's VulnerableRange.
func TestMatchDependency_MergesMethods(t *testing.T) {
	q := &fakeQuerier{
		// cveId, affectedId, source, status, versionType, version, lessThan, lessThanOrEqual, isValidVersion, changes
		versionRange: [][]any{
			{"CVE-1", "p1", "nvd", "affected", "semver", nil, "2.0.0", nil, nil, nil},
		},
		purl: [][]any{
			{"CVE-1"}, {"CVE-2"},
		},
		crit: [][]any{
			{"CVE-1"},
		},
	}
	dep := Dependency{Name: "lodash", Version: "1.5.0", Ecosystem: "npm", Purl: "pkg:npm/lodash@1.5.0", Key: "k"}

	matches, err := MatchDependency(context.Background(), q, dep)
	if err != nil {
		t.Fatal(err)
	}
	byCve := methodsByCve(matches)
	if len(byCve) != 2 {
		t.Fatalf("expected 2 distinct CVEs, got %d: %+v", len(byCve), matches)
	}

	m1 := byCve["CVE-1"]
	parts := strings.Split(m1.Method, ",")
	sort.Strings(parts)
	gotMethod := strings.Join(parts, ",")
	if gotMethod != "crit,purl,version-range:lessThan" {
		t.Fatalf("CVE-1 methods = %q, want all of version-range:lessThan,purl,crit", m1.Method)
	}
	if m1.VulnerableRange != "<2.0.0" {
		t.Fatalf("CVE-1 VulnerableRange = %q, want %q (from version-range)", m1.VulnerableRange, "<2.0.0")
	}

	if byCve["CVE-2"].Method != "purl" {
		t.Fatalf("CVE-2 method = %q, want purl", byCve["CVE-2"].Method)
	}
}

// CPE matching must run only when the dependency carries a CPE.
func TestMatchDependency_CPEGatedOnPresence(t *testing.T) {
	q := &fakeQuerier{
		cpeAffected: [][]any{{"CVE-CPE"}},
	}

	// No CPE → CPE method must not run, so no CVE-CPE.
	noCPE := Dependency{Name: "x", Version: "1.0.0", Ecosystem: "npm"}
	matches, _ := MatchDependency(context.Background(), q, noCPE)
	if _, ok := methodsByCve(matches)["CVE-CPE"]; ok {
		t.Fatalf("CPE match should not run without a CPE: %+v", matches)
	}

	// With CPE → CVE-CPE appears via the cpe method.
	withCPE := Dependency{Name: "x", Version: "1.0.0", Ecosystem: "npm", Cpe: "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}
	matches, _ = MatchDependency(context.Background(), q, withCPE)
	m := methodsByCve(matches)["CVE-CPE"]
	if m.Method != "cpe" {
		t.Fatalf("expected cpe method for CVE-CPE, got %q (%+v)", m.Method, matches)
	}
}

// CRIT only tags CVEs already discovered — it never introduces new ones.
func TestMatchDependency_CritTagsOnly(t *testing.T) {
	q := &fakeQuerier{
		purl: [][]any{{"CVE-A"}},
		crit: [][]any{{"CVE-A"}, {"CVE-ORPHAN"}}, // CVE-ORPHAN not matched by any discovery method
	}
	dep := Dependency{Name: "x", Version: "1.0.0", Ecosystem: "npm", Purl: "pkg:npm/x@1.0.0"}
	matches, _ := MatchDependency(context.Background(), q, dep)
	byCve := methodsByCve(matches)
	if _, ok := byCve["CVE-ORPHAN"]; ok {
		t.Fatalf("crit must not introduce CVE-ORPHAN: %+v", matches)
	}
	if got := byCve["CVE-A"].Method; got != "purl,crit" {
		t.Fatalf("CVE-A method = %q, want purl,crit", got)
	}
}

func TestMatchQueriesFilterInactiveMetadata(t *testing.T) {
	dep := Dependency{
		Name:      "lodash",
		Version:   "1.5.0",
		Ecosystem: "npm",
		Purl:      "pkg:npm/lodash@1.5.0",
		Cpe:       "cpe:2.3:a:vendor:product:1.5.0:*:*:*:*:*:*:*",
		Key:       "k",
	}
	q := &fakeQuerier{}
	_, err := MatchDependency(context.Background(), q, dep)
	if err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(q.queries, "\n")
	for _, want := range []string{
		`JOIN "CVEMetadata"`,
		`NOT IN ('REJECTED', 'WITHDRAWN')`,
		`EXISTS (
		    SELECT 1 FROM "CVEMetadata" cm`,
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected matcher SQL to contain %q; queries:\n%s", want, joined)
		}
	}
}

// ── wildcard suppression / alias collation ───────────────────────────────────

func cveSet(ms []Match) map[string]Match { return methodsByCve(ms) }

// vr is a version-range fake row: cveId, affectedId, source, status, versionType,
// version, lessThan, lessThanOrEqual, isValidVersion, changes.
func vr(cve, prod, status, version string, lessThan any) []any {
	var v any
	if version != "" {
		v = version
	}
	return []any{cve, prod, "osv", status, "semver", v, lessThan, nil, nil, nil}
}

// Rule 1 (single CVE): a "*" row coexisting with a specific range; installed
// above the range ⇒ the wildcard is discarded and nothing matches.
func TestSuppress_WildcardDroppedWhenSpecific(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vr("CVE-1", "p1", "affected", "*", nil),
		vr("CVE-1", "p1", "affected", "", "2.0.0"),
	}}
	dep := Dependency{Name: "x", Version: "5.0.0", Ecosystem: "npm"}
	matches, _ := MatchDependency(context.Background(), q, dep)
	if _, ok := cveSet(matches)["CVE-1"]; ok {
		t.Fatalf("CVE-1 wildcard should be suppressed (installed above specific range): %+v", matches)
	}
}

// Rule 2: a "*" that is the ONLY evidence stays a valid all-versions match.
func TestKeep_WildcardOnlyIsValid(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{vr("CVE-2", "p1", "affected", "*", nil)}}
	dep := Dependency{Name: "x", Version: "5.0.0", Ecosystem: "npm"}
	m := cveSet(MatchDependencyMust(t, q, dep))["CVE-2"]
	if m.CveID != "CVE-2" || m.VulnerableRange != "*" || !strings.Contains(m.Method, "version-range:wildcard") {
		t.Fatalf("CVE-2 should be kept as all-versions wildcard: %+v", m)
	}
}

// A coarse CPE hit is dropped from the method list when version-range supplies
// specific evidence for the same CVE.
func TestSuppress_CoarseCPEWhenSpecific(t *testing.T) {
	q := &fakeQuerier{
		versionRange: [][]any{vr("CVE-3", "p1", "affected", "", "6.0.0")},
		cpeAffected:  [][]any{{"CVE-3"}},
	}
	dep := Dependency{Name: "x", Version: "5.0.0", Ecosystem: "npm", Cpe: "cpe:2.3:a:v:p:5.0:*:*:*:*:*:*:*"}
	m := cveSet(MatchDependencyMust(t, q, dep))["CVE-3"]
	if m.CveID != "CVE-3" || strings.Contains(m.Method, "cpe") || m.Method != "version-range:lessThan" {
		t.Fatalf("CVE-3 should keep version-range and drop cpe: %+v", m)
	}
}

// Alias collation: "*" on CVE-X + "<2.3.1" on alias GHSA-Y. Installed above the
// range ⇒ both gone (the alias's specific fact suppresses CVE-X's wildcard).
func TestSuppress_AliasGroupAboveRange(t *testing.T) {
	q := &fakeQuerier{
		versionRange: [][]any{
			vr("CVE-X", "px", "affected", "*", nil),
			vr("GHSA-Y", "py", "affected", "", "2.3.1"),
		},
		alias: [][]any{{"CVE-X", "GHSA-Y"}},
	}
	dep := Dependency{Name: "x", Version: "5.0.0", Ecosystem: "npm"}
	matches := MatchDependencyMust(t, q, dep)
	if len(matches) != 0 {
		t.Fatalf("alias group above range should yield no matches, got %+v", matches)
	}
}

// Only a pair with both ends among the matched ids joins two of them, so the query asks
// for no other: some advisories have a very large number of aliases.
func TestAliasQueryNamesBothEnds(t *testing.T) {
	q := &fakeQuerier{alias: [][]any{{"CVE-X", "GHSA-Y"}}}
	groups, _, err := resolveAliasGroups(context.Background(), q, []string{"CVE-X", "GHSA-Y", "CVE-Z"})
	if err != nil {
		t.Fatal(err)
	}
	if groups["CVE-X"] != groups["GHSA-Y"] || groups["CVE-Z"] == groups["CVE-X"] {
		t.Fatalf("groups = %v, want CVE-X with GHSA-Y and CVE-Z alone", groups)
	}
	if len(q.queries) != 1 || !strings.Contains(q.queries[0], `"primaryCveId" = ANY($1) AND "aliasCveId" = ANY($1)`) {
		t.Fatalf("the alias query must ask for both ends: %v", q.queries)
	}
}

// Same alias group, installed inside the range ⇒ GHSA-Y matches (specific),
// CVE-X's wildcard is still suppressed.
func TestSuppress_AliasGroupInRange(t *testing.T) {
	q := &fakeQuerier{
		versionRange: [][]any{
			vr("CVE-X", "px", "affected", "*", nil),
			vr("GHSA-Y", "py", "affected", "", "2.3.1"),
		},
		alias: [][]any{{"CVE-X", "GHSA-Y"}},
	}
	dep := Dependency{Name: "x", Version: "2.0.0", Ecosystem: "npm"}
	byCve := cveSet(MatchDependencyMust(t, q, dep))
	if _, ok := byCve["CVE-X"]; ok {
		t.Fatalf("CVE-X wildcard should be suppressed by alias's specific range: %+v", byCve)
	}
	m, ok := byCve["GHSA-Y"]
	if !ok || m.VulnerableRange != "<2.3.1" {
		t.Fatalf("GHSA-Y should match in range with <2.3.1: %+v", byCve)
	}
}

// A version-less PURL is coarse and is suppressed when the CVE has specific
// version evidence the installed version sits outside of.
func TestSuppress_VersionlessPurl(t *testing.T) {
	q := &fakeQuerier{
		versionRange: [][]any{vr("CVE-5", "p1", "affected", "", "3.0.0")},
		purl:         [][]any{{"CVE-5"}},
	}
	dep := Dependency{Name: "x", Version: "5.0.0", Ecosystem: "npm", Purl: "pkg:npm/x"}
	if _, ok := cveSet(MatchDependencyMust(t, q, dep))["CVE-5"]; ok {
		t.Fatalf("CVE-5 version-less purl should be suppressed by out-of-range specific data")
	}
}

// CRIT runs after suppression and must not resurrect a dropped CVE.
func TestCrit_AfterSuppression(t *testing.T) {
	q := &fakeQuerier{
		versionRange: [][]any{
			vr("CVE-6", "p1", "affected", "*", nil),
			vr("CVE-6", "p1", "affected", "", "2.0.0"),
		},
		crit: [][]any{{"CVE-6"}},
	}
	dep := Dependency{Name: "x", Version: "5.0.0", Ecosystem: "npm"}
	if _, ok := cveSet(MatchDependencyMust(t, q, dep))["CVE-6"]; ok {
		t.Fatalf("crit must not resurrect a suppressed CVE-6")
	}
}

func MatchDependencyMust(t *testing.T, q Querier, dep Dependency) []Match {
	t.Helper()
	m, err := MatchDependency(context.Background(), q, dep)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestCPEPrefix(t *testing.T) {
	cases := []struct{ in, want string }{
		{"cpe:2.3:a:openssl:openssl:3.0.1:*:*:*:*:*:*:*", "cpe:2.3:a:openssl:openssl"},
		{"cpe:2.3:o:linux:linux_kernel:5.0", "cpe:2.3:o:linux:linux_kernel"},
		{"cpe:/a:legacy:uri", ""}, // not 2.3
		{"garbage", ""},
	}
	for _, c := range cases {
		if got := cpePrefix(c.in); got != c.want {
			t.Errorf("cpePrefix(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestAppendMethod(t *testing.T) {
	if got := appendMethod("", "purl"); got != "purl" {
		t.Fatalf("append to empty: %q", got)
	}
	if got := appendMethod("purl", "crit"); got != "purl,crit" {
		t.Fatalf("append new: %q", got)
	}
	if got := appendMethod("purl,crit", "purl"); got != "purl,crit" {
		t.Fatalf("append duplicate should be a no-op: %q", got)
	}
}

// BuildPurl is documented as the inverse of ParsePurl, so every canonical PURL
// shape must round-trip through ParsePurl: the ecosystem maps back through
// ecosystemFromType, the fullName is percent-unescaped, and the version is kept.
// For ecosystems BuildPurl normalizes the native name (npm @scope/pkg →
// pkg:npm/scope/pkg, maven group:artifact → pkg:maven/group/artifact), we
// assert the parse of the canonical PURL, not a round-trip of the original name.
func TestParsePurl_RoundTrip(t *testing.T) {
	cases := []struct {
		purl, ecosystem, fullName, version string
	}{
		{"pkg:npm/scope/pkg@1.0.0", "npm", "scope/pkg", "1.0.0"},
		{"pkg:npm/scope/pkg", "npm", "scope/pkg", ""},
		{"pkg:npm/lodash@4.17.21", "npm", "lodash", "4.17.21"},
		{"pkg:npm/lodash", "npm", "lodash", ""},
		{"pkg:maven/org.apache.commons/commons-lang3@3.14.0", "maven", "org.apache.commons/commons-lang3", "3.14.0"},
		{"pkg:maven/org.apache.commons/commons-lang3", "maven", "org.apache.commons/commons-lang3", ""},
		{"pkg:pypi/requests@2.31.0", "pypi", "requests", "2.31.0"},
		{"pkg:golang/github.com/pkg/errors@0.9.1", "golang", "github.com/pkg/errors", "0.9.1"},
		{"pkg:golang/github.com%2Fcloudflare%2Fcircl@1.6.3", "golang", "github.com/cloudflare/circl", "1.6.3"},
		{"pkg:cargo/serde@1.0.197", "cargo", "serde", "1.0.197"},
	}
	for _, tc := range cases {
		eco, fullName, version := ParsePurl(tc.purl)
		if eco != tc.ecosystem {
			t.Errorf("ParsePurl(%q) ecosystem = %q, want %q", tc.purl, eco, tc.ecosystem)
		}
		if fullName != tc.fullName {
			t.Errorf("ParsePurl(%q) fullName = %q, want %q", tc.purl, fullName, tc.fullName)
		}
		if version != tc.version {
			t.Errorf("ParsePurl(%q) version = %q, want %q", tc.purl, version, tc.version)
		}
	}

	// A full round trip using BuildPurl for the ecosystems whose native names
	// are already in the canonical PURL form (not scoped npm or maven).
	rt := []struct {
		name, version, ecosystem string
	}{
		{"requests", "2.31.0", "pypi"},
		{"github.com/pkg/errors", "0.9.1", "golang"},
		{"serde", "1.0.197", "cargo"},
		{"lodash", "4.17.21", "npm"},
	}
	for _, tc := range rt {
		purl := parse.BuildPurl(tc.name, tc.version, tc.ecosystem)
		if purl == "" {
			t.Fatalf("BuildPurl(%q, %q, %q) = %q, want a non-empty PURL", tc.name, tc.version, tc.ecosystem, purl)
		}
		eco, fullName, version := ParsePurl(purl)
		if eco != tc.ecosystem {
			t.Errorf("ParsePurl(BuildPurl(%q,%q,%q)) ecosystem = %q, want %q", tc.name, tc.version, tc.ecosystem, eco, tc.ecosystem)
		}
		if fullName != tc.name {
			t.Errorf("ParsePurl(BuildPurl(%q,%q,%q)) fullName = %q, want %q", tc.name, tc.version, tc.ecosystem, fullName, tc.name)
		}
		if version != tc.version {
			t.Errorf("ParsePurl(BuildPurl(%q,%q,%q)) version = %q, want %q", tc.name, tc.version, tc.ecosystem, version, tc.version)
		}
	}
}

// ParsePurl must never panic and must be deterministic for arbitrary strings,
// including the malformed shapes the spec allows (subpath and qualifiers trail
// the version and are dropped before splitting).
func TestParsePurl_NoPanicOnMalformedInput(t *testing.T) {
	corpus := []string{
		"",
		"pkg:",
		"pkg:npm",
		"pkg:npm/",
		"pkg:npm/name@",
		"pkg:npm/name@1.0.0#subpath",
		"pkg:npm/name@1.0.0?extension=tar.gz",
		"pkg:npm/name@1.0.0#sub/path?extension=tar.gz",
		"pkg:npm/%40scope%2Fpkg@1.0.0",
		"pkg:golang/github.com%2Fcloudflare%2Fcircl@1.6.3",
		"pkg:maven/org.apache.commons/commons-lang3@3.14.0",
		"not-a-purl",
		"pkg:unknown/name@1.0.0",
		"pkg:npm/name@@",
		"pkg:npm/name@1.0.0@2.0.0",
		"pkg:npm/%zz",
		"pkg:npm/name@1.0.0?extension=tar.gz&platform=linux",
	}
	for _, in := range corpus {
		t.Run(in, func(t *testing.T) {
			var eco, name, version string
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("ParsePurl(%q) panicked: %v", in, r)
					}
				}()
				eco, name, version = ParsePurl(in)
			}()
			eco2, name2, version2 := ParsePurl(in)
			if eco != eco2 || name != name2 || version != version2 {
				t.Fatalf("ParsePurl(%q) is not deterministic: (%q,%q,%q) then (%q,%q,%q)",
					in, eco, name, version, eco2, name2, version2)
			}
		})
	}
}

// Subpath and qualifiers trail the version in a PURL and must be dropped before
// the version is split off: a qualifier leaking into the version would corrupt
// every comparison downstream. Pin the values, not just the absence of a panic.
func TestParsePurl_StripsSubpathAndQualifiers(t *testing.T) {
	cases := []struct {
		purl, ecosystem, fullName, version string
	}{
		{"", "", "", ""},
		{"not-a-purl", "", "", ""},
		{"pkg:npm/name@", "npm", "name", ""},
		{"pkg:npm/name@1.0.0#subpath", "npm", "name", "1.0.0"},
		{"pkg:npm/name@1.0.0?extension=tar.gz", "npm", "name", "1.0.0"},
		{"pkg:npm/name@1.0.0?extension=tar.gz&platform=linux", "npm", "name", "1.0.0"},
		{"pkg:npm/name@1.0.0#sub/path?extension=tar.gz", "npm", "name", "1.0.0"},
		{"pkg:maven/org.apache/commons@3.14.0?type=jar#src", "maven", "org.apache/commons", "3.14.0"},
		{"pkg:npm/%40scope%2Fpkg@1.0.0", "npm", "@scope/pkg", "1.0.0"},
	}
	for _, tc := range cases {
		eco, fullName, version := ParsePurl(tc.purl)
		if eco != tc.ecosystem || fullName != tc.fullName || version != tc.version {
			t.Errorf("ParsePurl(%q) = (%q, %q, %q), want (%q, %q, %q)",
				tc.purl, eco, fullName, version, tc.ecosystem, tc.fullName, tc.version)
		}
	}
}

// "introduced 0, never fixed" arrives as `0 .. *` from OSV and GitHub, while cve.org
// records the same advisory as a bare exact `0`. The bare 0 is a placeholder for "from
// the beginning", not a specific version, so it must not discard the open range as
// over-broad evidence. Before this, babel-traverse 6.26.0 was missed for
// GHSA-67hx-6x53-jw92 / CVE-2023-45133.
func TestKeep_OpenRangeWhenAliasHasBareZero(t *testing.T) {
	q := &fakeQuerier{
		versionRange: [][]any{
			vr("GHSA-Z", "osv-p", "affected", "0", "*"),
			vr("CVE-Z", "cve-org-p", "affected", "0", nil),
			vr("CVE-Z", "osv-p2", "affected", "0", "*"),
		},
		alias: [][]any{{"CVE-Z", "GHSA-Z"}},
	}
	dep := Dependency{Name: "babel-traverse", Version: "6.26.0", Ecosystem: "npm"}
	byCve := cveSet(MatchDependencyMust(t, q, dep))
	for _, id := range []string{"GHSA-Z", "CVE-Z"} {
		m, ok := byCve[id]
		if !ok || !strings.Contains(m.Method, "version-range:wildcard") {
			t.Fatalf("%s should be kept as an open-ended match: %+v", id, byCve)
		}
	}
}

// A real exact version is still specific evidence: it discards a wildcard the
// installed version sits outside of.
func TestSuppress_RealExactVersionStillSpecific(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vr("CVE-W", "p1", "affected", "*", nil),
		vr("CVE-W", "p2", "affected", "2.0.0", nil),
	}}
	dep := Dependency{Name: "x", Version: "5.0.0", Ecosystem: "npm"}
	if _, ok := cveSet(MatchDependencyMust(t, q, dep))["CVE-W"]; ok {
		t.Fatal("an exact 2.0.0 is specific evidence; the wildcard should be suppressed at 5.0.0")
	}
}

func TestRowIsZeroPlaceholder(t *testing.T) {
	cases := []struct {
		r    affRow
		want bool
	}{
		{affRow{version: "0"}, true},
		{affRow{version: "0.0.0"}, true},
		{affRow{version: "0", lessThan: "1.2.3"}, false},
		{affRow{version: "0", lessThanOrEqual: "1.2.3"}, false},
		{affRow{version: "0", lessThan: "*"}, false},
		{affRow{version: "1.0.0"}, false},
		{affRow{version: "0.1"}, false},
		{affRow{}, false},
	}
	for _, c := range cases {
		if got := rowIsZeroPlaceholder(c.r); got != c.want {
			t.Errorf("rowIsZeroPlaceholder(%+v) = %v, want %v", c.r, got, c.want)
		}
	}
}

// OSV lists the affected releases beside an open-ended "introduced 0, never fixed"
// range as `versions`. They are the range spelled out, so they must not cancel it:
// MAL-2025-653 (eslint-v9) marks the whole package malicious, and an install that is
// not one of the listed releases is still the malicious package.
func TestKeep_OpenRangeNextToEnumeratedVersions(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vr("MAL-1", "p", "affected", "0", "*"),
		vr("MAL-1", "p", "affected", "9.9.9", nil),
	}}
	dep := Dependency{Name: "eslint-v9", Version: "9.0.0", Ecosystem: "npm"}
	m, ok := cveSet(MatchDependencyMust(t, q, dep))["MAL-1"]
	if !ok || !strings.Contains(m.Method, "version-range:wildcard") {
		t.Fatalf("an open range must survive its own enumerated versions: %+v", m)
	}
}

// A legacy bare "*" is still discarded by an enumerated exact version: that pairing
// says "these releases", not "everything".
func TestSuppress_BareWildcardStillLosesToExactVersion(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vr("CVE-B", "p1", "affected", "*", nil),
		vr("CVE-B", "p2", "affected", "2.0.0", nil),
	}}
	dep := Dependency{Name: "x", Version: "5.0.0", Ecosystem: "npm"}
	if _, ok := cveSet(MatchDependencyMust(t, q, dep))["CVE-B"]; ok {
		t.Fatal("a bare wildcard must still lose to an exact version")
	}
}

// A bounded range says the package WAS fixed, so it does cancel an open range.
func TestSuppress_OpenRangeLosesToBoundedFix(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vr("CVE-F", "p", "affected", "0", "*"),
		vr("CVE-F", "p2", "affected", "", "2.0.0"),
	}}
	dep := Dependency{Name: "x", Version: "5.0.0", Ecosystem: "npm"}
	if _, ok := cveSet(MatchDependencyMust(t, q, dep))["CVE-F"]; ok {
		t.Fatal("an open range must lose to a bounded fix the install sits above")
	}
}

// cve.org and GitLab write "no stated start" as version 0; GitHub and OSV work out
// where the bug entered. For one fix the later start is the stronger statement:
// webpack 1.15.0 predates the code CVE-2024-43788 is about.
func TestZeroStartLosesToARealStartWithTheSameFix(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vrs("CVE-W", "cveorg-p", "cve.org", "affected", "0", "5.94.0"),
		vrs("CVE-W", "gh-p", "github", "affected", "5.0.0-alpha.0", "5.94.0"),
	}}
	old := Dependency{Name: "webpack", Version: "1.15.0", Ecosystem: "npm"}
	if _, ok := cveSet(MatchDependencyMust(t, q, old))["CVE-W"]; ok {
		t.Fatal("1.15.0 is before the stated start 5.0.0-alpha.0 and must not match")
	}
	in := Dependency{Name: "webpack", Version: "5.50.0", Ecosystem: "npm"}
	if _, ok := cveSet(MatchDependencyMust(t, q, in))["CVE-W"]; !ok {
		t.Fatal("5.50.0 is inside the bounded range and must match")
	}
}

// With no counterpart the zero-start range is all the evidence there is.
func TestZeroStartKeptWhenNothingMoreSpecificExists(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{vr("CVE-Y", "p", "affected", "0", "5.94.0")}}
	dep := Dependency{Name: "x", Version: "1.0.0", Ecosystem: "npm"}
	if _, ok := cveSet(MatchDependencyMust(t, q, dep))["CVE-Y"]; !ok {
		t.Fatal("a lone 0..<5.94.0 must still match 1.0.0")
	}
}

// A different fix is a different claim: nothing is superseded.
func TestZeroStartKeptWhenTheFixesDiffer(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vr("CVE-V", "p1", "affected", "0", "3.0.0"),
		vr("CVE-V", "p2", "affected", "2.0.0", "2.5.0"),
	}}
	dep := Dependency{Name: "x", Version: "1.0.0", Ecosystem: "npm"}
	if _, ok := cveSet(MatchDependencyMust(t, q, dep))["CVE-V"]; !ok {
		t.Fatal("ranges ending at different fixes must not supersede one another")
	}
}

// RustSec says rsa's Marvin attack was never patched; GitHub and cve.org record only the
// "<= 0.9.6" seen when it was reported. The ecosystem's own statement is not retracted by
// an aggregator's bound, so 0.9.9 stays flagged under the RUSTSEC id.
func TestEcosystemAuthorityNeverFixedSurvivesAnAggregatorBound(t *testing.T) {
	q := &fakeQuerier{
		versionRange: [][]any{
			vr("RUSTSEC-2023-0071", "rustsec-p", "affected", "0.0.0-0", "*"),
			[]any{"CVE-2023-49092", "gh-p", "github", "affected", "semver", "0", nil, "0.9.6", nil, nil},
		},
		alias: [][]any{{"CVE-2023-49092", "RUSTSEC-2023-0071"}},
	}
	dep := Dependency{Name: "rsa", Version: "0.9.9", Ecosystem: "cargo"}
	got := cveSet(MatchDependencyMust(t, q, dep))
	if _, ok := got["RUSTSEC-2023-0071"]; !ok {
		t.Fatalf("the RustSec never-fixed advisory must survive, got %v", got)
	}
	if _, ok := got["CVE-2023-49092"]; ok {
		t.Errorf("0.9.9 is above the aggregator's <= 0.9.6 and must not match it, got %v", got)
	}
}

// An aggregator's open range still loses to a bounded fix; only an ecosystem's own id is
// treated as authority.
func TestNonAuthoritativeOpenRangeStillLosesToABoundedFix(t *testing.T) {
	q := &fakeQuerier{
		versionRange: [][]any{
			vr("GHSA-open", "p1", "affected", "0", "*"),
			[]any{"CVE-bounded", "p2", "github", "affected", "semver", "0", nil, "0.9.6", nil, nil},
		},
		alias: [][]any{{"CVE-bounded", "GHSA-open"}},
	}
	dep := Dependency{Name: "rsa", Version: "0.9.9", Ecosystem: "cargo"}
	if got := cveSet(MatchDependencyMust(t, q, dep)); len(got) != 0 {
		t.Fatalf("a GHSA open range must lose to the bounded fix, got %v", got)
	}
}

// vrs is vr with an explicit source.
func vrs(cve, prod, src, status, version string, lessThan any) []any {
	r := vr(cve, prod, status, version, lessThan)
	r[2] = src
	return r
}

// cve.org lists uuid as 0 .. < 11.1.1 AND 11.0.0 .. < 11.1.1; GitHub says < 11.1.1.
// One source stating both is stating the union, not correcting itself, so the zero-start
// range stands and uuid 2.0.3 is still flagged.
func TestZeroStartKeptWhenTheSameSourceStatesItToo(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vrs("CVE-U", "cveorg-a", "cve.org", "affected", "0", "11.1.1"),
		vrs("CVE-U", "cveorg-b", "cve.org", "affected", "11.0.0", "11.1.1"),
		vrs("CVE-U", "gh-a", "github", "affected", "0", "11.1.1"),
	}}
	dep := Dependency{Name: "uuid", Version: "2.0.3", Ecosystem: "npm"}
	if _, ok := cveSet(MatchDependencyMust(t, q, dep))["CVE-U"]; !ok {
		t.Fatal("uuid 2.0.3 is below 11.1.1 and must stay flagged")
	}
}

// cve.org states next's CVE-2026-27980 as one range; GitHub states it branch by branch
// (15.x was fixed by a backport at 15.5.14). 15.5.15 is past that fix.
func TestFinerBranchRangesBeatACoarseRangeThatFillsTheGap(t *testing.T) {
	rows := [][]any{
		vrs("CVE-N", "cveorg-p", "cve.org", "affected", "10.0.0", "16.1.7"),
		vrs("GHSA-N", "gh-a", "github", "affected", "10.0.0", "15.5.14"),
		vrs("GHSA-N", "gh-b", "github", "affected", "16.0.0-beta.0", "16.1.7"),
	}
	q := &fakeQuerier{versionRange: rows, alias: [][]any{{"CVE-N", "GHSA-N"}}}
	got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "next", Version: "15.5.15", Ecosystem: "npm"}))
	if len(got) != 0 {
		t.Fatalf("15.5.15 is past the 15.x backport fix and must not match, got %v", got)
	}
	// 15.5.0 is before the backport: still affected.
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "next", Version: "15.5.0", Ecosystem: "npm"})); len(got) == 0 {
		t.Fatal("15.5.0 is inside 10.0.0..<15.5.14 and must match")
	}
	// 16.0.5 is inside the second branch.
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "next", Version: "16.0.5", Ecosystem: "npm"})); len(got) == 0 {
		t.Fatal("16.0.5 is inside 16.0.0-beta.0..<16.1.7 and must match")
	}
}

// A source that merely knows less does not have the shape of a backport: the envelopes
// differ, so the coarse range stands.
func TestCoarseRangeStandsWhenTheEnvelopesDiffer(t *testing.T) {
	rows := [][]any{
		vrs("CVE-M", "cveorg-p", "cve.org", "affected", "10.0.0", "16.1.7"),
		vrs("GHSA-M", "gh-a", "github", "affected", "10.0.0", "12.0.0"),
		vrs("GHSA-M", "gh-b", "github", "affected", "13.0.0", "14.0.0"),
	}
	q := &fakeQuerier{versionRange: rows, alias: [][]any{{"CVE-M", "GHSA-M"}}}
	got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "x", Version: "15.0.0", Ecosystem: "npm"}))
	if _, ok := got["CVE-M"]; !ok {
		t.Fatalf("a finer source with a smaller envelope must not retract the coarse range, got %v", got)
	}
}

// Within one CVE, GitLab states both the branch ranges and an extra range spanning them
// (10.0.0..<16.1.7), the envelope that fills the 15.x backport gap. cve.org and GitHub
// state only the branches. 15.5.15 sits in the gap.
func TestEnvelopeRangeThatFillsAGapIsDropped(t *testing.T) {
	rows := [][]any{
		vrs("CVE-E", "cveorg-a", "cve.org", "affected", "10.0.0", "15.5.14"),
		vrs("CVE-E", "cveorg-b", "cve.org", "affected", "16.0.0-beta.0", "16.1.7"),
		vrs("CVE-E", "gl-a", "gitlab", "affected", "10.0.0", "15.5.14"),
		vrs("CVE-E", "gl-b", "gitlab", "affected", "16.0.0-beta.0", "16.1.7"),
		vrs("CVE-E", "gl-c", "gitlab", "affected", "10.0.0", "16.1.7"),
	}
	q := &fakeQuerier{versionRange: rows}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "next", Version: "15.5.15", Ecosystem: "npm"})); len(got) != 0 {
		t.Fatalf("15.5.15 is past the 15.x backport fix and must not match, got %v", got)
	}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "next", Version: "15.0.0", Ecosystem: "npm"})); len(got) == 0 {
		t.Fatal("15.0.0 is inside 10.0.0..<15.5.14 and must match")
	}
}

// Real advisories name the registry by more hosts than the canonical one:
// pypi.python.org (17,000 rows), golang.org/pkg, nuget.org/packages and the nuget v3
// index, repo.packagist.org, repo.hex.pm, pkg.julialang.org. A host missing from the
// evidence meant the package's advisories were never matched at all.
func TestEcosystemEvidenceCoversTheRegistryHostsAdvisoriesUse(t *testing.T) {
	want := map[string][]string{
		"pypi":      {"https://pypi.python.org"},
		"go":        {"https://golang.org/pkg"},
		"nuget":     {"https://nuget.org/packages", "https://api.nuget.org/v3/index.json"},
		"packagist": {"https://repo.packagist.org"},
		"hex":       {"https://repo.hex.pm"},
		"julia":     {"https://pkg.julialang.org"},
	}
	for eco, hosts := range want {
		_, urls, _, ok := EcosystemEvidence(eco)
		if !ok {
			t.Fatalf("%s: no evidence", eco)
		}
		have := map[string]bool{}
		for _, u := range urls {
			have[u] = true
		}
		for _, h := range hosts {
			if !have[h] {
				t.Errorf("%s evidence is missing %s", eco, h)
			}
		}
	}
}

// vrle is vrs with an inclusive upper bound (lessThanOrEqual), which is how cve.org,
// GitLab and NVD write the last affected release.
func vrle(cve, prod, src, status, version string, lessThanOrEqual any) []any {
	r := vrs(cve, prod, src, status, version, nil)
	r[7] = lessThanOrEqual
	return r
}

// cryptiles CVE-2018-1000620: GitLab and cve.org write `0 .. <= 4.1.1`; GitHub and OSV
// write `3.1.0 .. < 4.1.2`. The same end spelled two ways, so the later start stands and
// 0.2.2, which predates randomDigits, does not match.
func TestZeroStartLosesWhenTheFixIsSpelledInclusive(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vrle("CVE-C", "gl-p", "gitlab", "affected", "0", "4.1.1"),
		vrs("CVE-C", "gh-p", "github", "affected", "3.1.0", "4.1.2"),
	}}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "cryptiles", Version: "0.2.2", Ecosystem: "npm"})); len(got) != 0 {
		t.Fatalf("0.2.2 is before the stated start 3.1.0 and must not match, got %v", got)
	}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "cryptiles", Version: "4.1.1", Ecosystem: "npm"})); len(got) == 0 {
		t.Fatal("4.1.1 is the last affected release and must match")
	}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "cryptiles", Version: "4.1.2", Ecosystem: "npm"})); len(got) != 0 {
		t.Fatalf("4.1.2 is the fix and must not match, got %v", got)
	}
}

// An inclusive bound is not rewritten when it has no successor to name: a pre-release or
// a suffixed version is compared as written, so two different ends are never merged.
func TestZeroStartKeptWhenAnInclusiveEndIsNotPlainNumeric(t *testing.T) {
	q := &fakeQuerier{versionRange: [][]any{
		vrle("CVE-D", "gl-p", "gitlab", "affected", "0", "4.1.1-rc1"),
		vrs("CVE-D", "gh-p", "github", "affected", "3.1.0", "4.1.2"),
	}}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "x", Version: "1.0.0", Ecosystem: "npm"})); len(got) == 0 {
		t.Fatal("ends that cannot be shown equal must not supersede one another")
	}
}

// brace-expansion CVE-2026-14257: cve.org states one coarse `0 .. <= 5.0.7`; GitHub states
// it per branch (`< 1.1.17`, `2.0.0 .. < 2.1.3`, `3.0.0 .. < 3.0.3`, `4.0.0 .. < 5.0.8`).
// The ends are the same (<= 5.0.7 is < 5.0.8), so 1.1.21, past the 1.x fix, is not affected.
func TestFinerBranchRangesBeatACoarseRangeWithAnInclusiveEnd(t *testing.T) {
	rows := [][]any{
		vrle("CVE-B", "cveorg-p", "cve.org", "affected", "0", "5.0.7"),
		vrs("GHSA-B", "gh-a", "github", "affected", "0", "1.1.17"),
		vrs("GHSA-B", "gh-b", "github", "affected", "2.0.0", "2.1.3"),
		vrs("GHSA-B", "gh-c", "github", "affected", "3.0.0", "3.0.3"),
		vrs("GHSA-B", "gh-d", "github", "affected", "4.0.0", "5.0.8"),
	}
	q := &fakeQuerier{versionRange: rows, alias: [][]any{{"CVE-B", "GHSA-B"}}}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "brace-expansion", Version: "1.1.21", Ecosystem: "npm"})); len(got) != 0 {
		t.Fatalf("1.1.21 is past the 1.x fix and must not match, got %v", got)
	}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "brace-expansion", Version: "1.1.16", Ecosystem: "npm"})); len(got) == 0 {
		t.Fatal("1.1.16 is inside < 1.1.17 and must match")
	}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "brace-expansion", Version: "2.1.2", Ecosystem: "npm"})); len(got) == 0 {
		t.Fatal("2.1.2 is inside 2.0.0 .. < 2.1.3 and must match")
	}
}

// cve.org lists brace-expansion's CVE-2026-14257 as a summary row `0 .. <= 5.0.7` beside the
// branches it summarises (`< 1.1.17`, `2.0.0 .. < 2.1.3`, `3.0.0 .. < 3.0.3`,
// `4.0.0 .. < 5.0.8`). One source, no other to corroborate: the summary is not a second
// claim, and 1.1.21 sits in the gap the branches leave.
func TestSameSourceEnvelopeRowDoesNotFillTheGapBetweenItsOwnBranches(t *testing.T) {
	rows := [][]any{
		vrle("CVE-S", "p", "cve.org", "affected", "0", "5.0.7"),
		vrle("CVE-S", "p", "cve.org", "affected", "0", "5.0.7"),
		vrs("CVE-S", "p", "cve.org", "affected", "0", "1.1.17"),
		vrs("CVE-S", "p", "cve.org", "affected", "2.0.0", "2.1.3"),
		vrs("CVE-S", "p", "cve.org", "affected", "3.0.0", "3.0.3"),
		vrs("CVE-S", "p", "cve.org", "affected", "4.0.0", "5.0.8"),
	}
	q := &fakeQuerier{versionRange: rows}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "brace-expansion", Version: "1.1.21", Ecosystem: "npm"})); len(got) != 0 {
		t.Fatalf("1.1.21 is past the 1.x fix and must not match, got %v", got)
	}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "brace-expansion", Version: "1.1.5", Ecosystem: "npm"})); len(got) == 0 {
		t.Fatal("1.1.5 is inside < 1.1.17 and must match")
	}
}

// commons-collections CVE-2015-6420: GitHub, GitLab and OSV say `< 3.2.2`; cve.org also
// carries `<= 3.2.2`, the common off-by-one (the release the others fix). The ecosystem
// sources agree on the fix, so 3.2.2 is not affected.
func TestInclusiveEndAtTheFixedReleaseStillMatchesReleasesBelowIt(t *testing.T) {
	rows := [][]any{
		vrle("CVE-O", "p", "cve.org", "affected", "0", "3.2.2"),
		vrle("CVE-O", "p", "cve.org", "affected", "20030418.083655", "20040616"),
		vrs("CVE-O", "p", "github", "affected", "0", "3.2.2"),
		vrs("CVE-O", "p", "gitlab", "affected", "0", "3.2.2"),
		vrs("CVE-O", "p", "gitlab", "affected", "0", "3.2.2"),
	}
	q := &fakeQuerier{versionRange: rows}
	if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "commons-collections", Version: "3.2.1", Ecosystem: "maven"})); len(got) == 0 {
		t.Fatal("3.2.1 is inside < 3.2.2 and must match")
	}
}

// TestVersionRangeTimeoutIsAnError: pgx reports a statement timeout from
// rows.Err, after Next returns false. Read as an empty result, a lookup that
// ran out of time said the package had no vulnerabilities.
func TestVersionRangeTimeoutIsAnError(t *testing.T) {
	q := &fakeQuerier{versionRangeErr: context.DeadlineExceeded}
	_, err := MatchDependency(context.Background(), q, Dependency{Name: "busybox", Version: "1.37.0-r31", Key: "busybox@1.37.0-r31"})
	if err == nil {
		t.Fatal("a timed-out version-range read returned no error")
	}
}

// The "@" of an npm scope is not the version separator.
func TestParsePurl_LiteralScope(t *testing.T) {
	for in, want := range map[string][3]string{
		"pkg:npm/@babel/core":              {"npm", "@babel/core", ""},
		"pkg:npm/@babel%2Fcore":            {"npm", "@babel/core", ""},
		"pkg:npm/@babel%2fcore":            {"npm", "@babel/core", ""},
		"pkg:npm/%40babel/core":            {"npm", "@babel/core", ""},
		"pkg:npm/%40babel%2Fcore":          {"npm", "@babel/core", ""},
		"pkg:npm/@babel/core@7.0.0":        {"npm", "@babel/core", "7.0.0"},
		"pkg:npm/@babel%2Fcore@7.0.0":      {"npm", "@babel/core", "7.0.0"},
		"pkg:npm/%40babel/core@7.0.0":      {"npm", "@babel/core", "7.0.0"},
		"pkg:npm/@babel/core?arch=x#lib":   {"npm", "@babel/core", ""},
		"pkg:github/o/r@release/1.0":       {"github", "o/r", "release/1.0"},
		"pkg:golang/github.com%2Fa%2Fb@v1": {"golang", "github.com/a/b", "v1"},
		"pkg:npm/lodash":                   {"npm", "lodash", ""},
		"pkg:npm/@3.1":                     {"npm", "", "3.1"},
	} {
		eco, name, version := ParsePurl(in)
		if got := [3]string{eco, name, version}; got != want {
			t.Errorf("ParsePurl(%q) = %q, want %q", in, got, want)
		}
	}
}

// A range that ends at a commit says nothing about releases: the record's own match stays
// inconclusive, and the "never fixed" of an alias stays.
func TestCommitBoundIsNoEvidenceOfAFix(t *testing.T) {
	const commit = "c45d7c49ea75133e52ab22a8e9e13173938e36ff"
	dep := Dependency{Name: "x", Version: "2.31.0", Ecosystem: "pypi"}
	method := func(q *fakeQuerier, id string) string { return cveSet(MatchDependencyMust(t, q, dep))[id].Method }

	for _, b := range [][2]string{{"0", commit}, {"< " + commit, ""}, {">= 0.1, < " + commit, ""}} {
		alone := &fakeQuerier{versionRange: [][]any{vr("GHSA-C", "p", "affected", b[0], b[1])}}
		if m := method(alone, "GHSA-C"); m != "version-range:unknown" {
			t.Errorf("%v: alone: %q, want an inconclusive match", b, m)
		}
		open := &fakeQuerier{
			versionRange: [][]any{vr("GHSA-C", "p", "affected", "2.0.0", "*"), vr("CVE-C", "p2", "affected", b[0], b[1])},
			alias:        [][]any{{"CVE-C", "GHSA-C"}},
		}
		if m := method(open, "GHSA-C"); !strings.Contains(m, "version-range:wildcard") {
			t.Errorf("%v: beside an open range: %q, want the open range kept", b, m)
		}
		fixed := &fakeQuerier{versionRange: [][]any{
			vr("GHSA-C", "p", "affected", b[0], b[1]), vr("GHSA-C", "p2", "affected", "0", "2.20.0")}}
		if m := method(fixed, "GHSA-C"); m != "" {
			t.Errorf("%v: beside a real fix below the version: %q, want none", b, m)
		}
	}
}

// OSS-Fuzz records say "never fixed" and name the fix, both in commits, and list the affected
// releases. Only the listed ones are affected.
func TestAFixInCommitsEndsANeverFixedInCommits(t *testing.T) {
	const (
		start  = "0c52200eb4e2d97e548a765d5f089858c41967b0"
		start2 = "9bf119832dbf625174794834c71b1e793450d87f"
		fix    = "f6860f1f3d8d4e92b9be0e5815355a8976c6e75b"
	)
	git := func(row []any, changes any) []any {
		row = slices.Clone(row)
		row[4], row[9] = "GIT", changes
		return row
	}
	fixes := `[{"at":"` + fix + `","status":"unaffected"}]`
	open, ended, listed := vr("OSV-1", "p", "affected", start, "*"), vr("OSV-1", "p", "affected", start, fix), vr("OSV-1", "p", "affected", "5.1.0", nil)
	for _, tc := range []struct {
		name, version, want string
		rows                [][]any
	}{
		{"after the fix", "5.10.0", "", [][]any{open, ended, listed}},
		{"a listed release", "5.1.0", "exact", [][]any{open, ended, listed}},
		{"no release listed", "5.10.0", "unknown", [][]any{open, ended}},
		{"the fix from another source", "5.10.0", "", [][]any{open, listed, vr("OSV-1", "p2", "affected", start, fix)}},
		{"any version, and the fix", "5.10.0", "unknown", [][]any{vr("OSV-1", "p", "affected", "*", "*"), ended}},
		{"any version, a listed release", "5.1.0", "exact", [][]any{vr("OSV-1", "p", "affected", "*", "*"), ended, listed}},
		{"any version only", "5.10.0", "wildcard", [][]any{vr("OSV-1", "p", "affected", "*", "*")}},
		{"the fix only", "5.10.0", "unknown", [][]any{ended}},
		{"the fix as a change of status", "5.10.0", "unknown", [][]any{git(open, fixes)}},
		{"a change that is no fix", "5.10.0", "wildcard", [][]any{git(open, `[{"at":"`+fix+`","status":"affected"}]`)}},
		{"any version, the fix as a change of status", "5.10.0", "unknown", [][]any{git(vr("OSV-1", "p", "affected", "*", "*"), fixes)}},
		{"fixed, and affected again", "5.10.0", "wildcard", [][]any{git(open, `[{"at":"`+fix+`","status":"unaffected"},{"at":"`+start2+`","status":"affected"}]`)}},
		{"from the first commit", "5.10.0", "unknown", [][]any{git(vr("OSV-1", "p", "affected", "0", "*"), nil), git(vr("OSV-1", "p", "affected", "0", fix), nil)}},
		{"from the first commit, another repository fixed", "5.10.0", "wildcard", [][]any{git(vr("OSV-1", "p", "affected", "0", "*"), nil), git(vr("OSV-1", "p2", "affected", "0", fix), nil)}},
		{"from the first release, the fix in a commit", "5.10.0", "wildcard", [][]any{vr("OSV-1", "p", "affected", "0", "*"), git(vr("OSV-1", "p", "affected", "0", fix), nil)}},
		{"never fixed only", "5.10.0", "wildcard", [][]any{open}},
		{"never fixed, releases listed", "5.10.0", "wildcard", [][]any{open, listed}},
		{"two repositories, one fixed", "5.10.0", "wildcard", [][]any{open, vr("OSV-1", "p2", "affected", start2, fix)}},
		{"two repositories, both fixed", "5.10.0", "unknown", [][]any{open, ended, vr("OSV-1", "p2", "affected", start2, "*"), vr("OSV-1", "p2", "affected", start2, fix)}},
		{"never fixed from a release on", "5.10.0", "wildcard", [][]any{open, ended, vr("OSV-1", "p", "affected", "2.0.0", "*")}},
	} {
		got := cveSet(MatchDependencyMust(t, &fakeQuerier{versionRange: tc.rows}, Dependency{Name: "x", Version: tc.version, Ecosystem: "pypi"}))["OSV-1"].Method
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A record that names only commits leaves every other evidence of a match as it is.
func TestAFixInCommitsKeepsOtherEvidence(t *testing.T) {
	const (
		start = "0c52200eb4e2d97e548a765d5f089858c41967b0"
		fix   = "f6860f1f3d8d4e92b9be0e5815355a8976c6e75b"
	)
	rows := func(id string) [][]any {
		return [][]any{vr(id, "p", "affected", start, "*"), vr(id, "p", "affected", start, fix)}
	}
	dep := Dependency{Name: "x", Version: "5.10.0", Ecosystem: "cargo", Purl: "pkg:cargo/x@5.10.0"}
	for _, tc := range []struct {
		name, id, want string
		purl           [][]any
	}{
		{"the registry names the release", "OSV-1", "version-range:wildcard,purl", [][]any{{"OSV-1"}}},
		{"no registry row", "OSV-1", "version-range:unknown", nil},
		{"the ecosystem says never fixed", "RUSTSEC-1", "version-range:wildcard", nil},
	} {
		q := &fakeQuerier{versionRange: rows(tc.id), purl: tc.purl}
		if got := cveSet(MatchDependencyMust(t, q, dep))[tc.id].Method; got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// An end that nobody can read leaves the range open. Only a readable end of the same vulnerability closes
// it, and that of a withdrawn record does not count (the query leaves it out).
func TestAnUnreadEndStaysOpen(t *testing.T) {
	for _, tc := range []struct {
		name, version, want string
		rows                [][]any
	}{
		{"alone", "2.31.0", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "unspecified")}},
		{"or later", "2.31.0", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "2.0.0 or later")}},
		{"a sign in the end", "2.31.0", "", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "<2.0.0")}},
		{"a list without spaces", "2.0.5", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "2.0.0,2.1.0")}},
		{"behind a list", "2.31.0", "", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "2.0.0,2.1.0")}},
		{"behind a list, beside all versions", "2.31.0", "", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "2.0.0,2.1.0"), vr("CVE-1", "p", "affected", "*", nil)}},
		// Behind the list its range has a plain end, and closes an unread one whose start it holds.
		{"beside a list from before", "2.31.0", "", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "unspecified"), vr("CVE-1", "p", "affected", "0.5.0", "2.0.0,2.1.0")}},
		{"beside a list from later", "2.31.0", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "unspecified"), vr("CVE-1", "p", "affected", "1.5.0", "2.0.0,2.1.0")}},
		{"beside a list, between its entries", "2.0.5", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "unspecified"), vr("CVE-1", "p", "affected", "0.5.0", "2.0.0,2.1.0")}},
		// Another record says all versions, and nothing says that there is a fix.
		{"beside all versions", "2.31.0", "version-range:wildcard", [][]any{vr("CVE-1", "p", "affected", "*", nil), vr("GHSA-1", "p2", "affected", "1.0.0", "unspecified")}},
		{"beside a readable end", "2.31.0", "", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "unspecified"), vr("GHSA-1", "p2", "affected", "1.0.0", "2.20.0")}},
		{"beside another end nobody can read", "2.31.0", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "unspecified"), vr("GHSA-1", "p2", "affected", "1.0.0", "n/a")}},
		{"beside a fix in a commit and a listed version", "5.1.2", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "5.1", "unspecified"), vr("CVE-1", "p", "affected", "*", "c953baa084607dd1d84c3bfcce3cf6a87c3e6e05"), vr("CVE-1", "p", "affected", "5.1", nil)}},
		{"beside a listed version", "2.31.0", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "unspecified"), vr("CVE-1", "p", "affected", "1.5.0", nil)}},
		{"an update of an older version", "2.31.0", "", [][]any{vr("CVE-1", "p", "affected", "0", "2.0 Update 13")}},
		{"an update of this version", "2.0", "version-range:lessThan", [][]any{vr("CVE-1", "p", "affected", "0", "2.0 Update 13")}},
		{"a commit beside a version", "4.2.0", "", [][]any{vr("CVE-1", "p", "affected", "0", "c45d7c49ea75133e52ab22a8e9e13173938e36ff"), vr("CVE-1", "p2", "affected", "2.0.0", "2.0.7")}},
	} {
		q := &fakeQuerier{versionRange: tc.rows, alias: [][]any{{"CVE-1", "GHSA-1"}}}
		if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "x", Version: tc.version, Ecosystem: "pypi"}))["CVE-1"].Method; got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// Fixed in 8.13.15 on one branch, and from 8.14.0 on to an end nobody can read (CVE-2021-43947).
func TestAnUnreadEndOfAnotherBranch(t *testing.T) {
	branches := [][]any{vr("CVE-1", "p", "affected", "", "8.13.15"), vr("CVE-1", "p", "affected", "8.14.0", "unspecified")}
	halves := [][]any{
		vr("CVE-1", "p", "affected", "unspecified", "8.5.12"), vr("CVE-1", "p", "affected", "8.6.0", "unspecified"),
		vr("CVE-1", "p", "affected", "unspecified", "8.13.4"), vr("CVE-1", "p", "affected", "8.14.0", "unspecified"),
		vr("CVE-1", "p", "affected", "unspecified", "8.15.1"),
	}
	apart := [][]any{vr("CVE-1", "p", "affected", "", "8.13.15"), vr("CVE-1", "p2", "affected", "8.14.0", "unspecified")}
	for _, tc := range []struct {
		version, want string
		rows          [][]any
	}{
		{"8.13.2", "version-range:lessThan", branches},
		{"8.13.20", "", branches},
		{"8.13.20", "", apart},
		{"8.14.2", "version-range:unknown", branches},
		{"8.14.2", "version-range:unknown", apart},
		{"8.14.2", "", append([][]any{vr("GHSA-1", "p3", "affected", "8.14.0", "8.14.1")}, branches...)},
		{"8.14.2", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "8.14.0", "unspecified"), vr("GHSA-1", "p2", "affected", "", "no-version-8")}},
		// The branch above has a readable end and the one of 19.4 has not (CVE-2022-22250).
		{"19.4.1", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "19.4", "19.4.2, 19.4.3"), vr("CVE-1", "p", "affected", "20.2", "20.2.3")}},
		{"19.4.1", "", [][]any{vr("CVE-1", "p", "affected", "19.4", "19.4.2, 19.4.3"), vr("GHSA-1", "p2", "affected", "19.0", "19.4.1")}},
		{"0.9.0", "", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "<2.0.0")}},
		// The bounds carry their sign (CVE-2026-28034, CVE-2025-9821).
		{"2.0.3", "", [][]any{vr("CVE-1", "p", "affected", "n/a", "<= 1.2")}},
		{"1.2.0", "version-range:lessThanOrEqual", [][]any{vr("CVE-1", "p", "affected", "n/a", "<= 1.2.0")}},
		{"4.3.9", "", [][]any{vr("CVE-1", "p", "affected", ">= 4.4.0", "< 4.4.17")}},
		{"4.4.17", "", [][]any{vr("CVE-1", "p", "affected", ">= 4.4.0", "< 4.4.17")}},
		{"4.4.16", "version-range:lessThan", [][]any{vr("CVE-1", "p", "affected", ">= 4.4.0", "< 4.4.17")}},
		// A range written in two halves (CVE-2020-36288): the half without a start holds 8.13.2.
		{"8.13.2", "version-range:lessThan", halves},
		{"8.13.2", "version-range:wildcard", [][]any{vr("CVE-1", "p", "affected", "*", "8.13.4"), vr("CVE-1", "p", "affected", "8.6.0", "unspecified")}},
		{"8.16.0", "", halves},
		{"8.13.2", "version-range:lessThan", append([][]any{vr("CVE-1", "p", "unaffected", "unspecified", "9.0")}, halves...)},
		{"0.9.0", "", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "2.0,2.1")}},
		{"1.5.0", "version-range:unknown", [][]any{vr("CVE-1", "p", "affected", "1.0.0", "2.0,2.1")}},
		// Not affected before 8.x: 8.5 is not cleared, 7.9 is.
		{"8.5.0", "version-range:lessThan", [][]any{vr("CVE-1", "p", "affected", "7.0.0", "9.0.0"), vr("CVE-1", "p", "unaffected", "7.0.0", "8.x")}},
		{"7.9.0", "", [][]any{vr("CVE-1", "p", "affected", "7.0.0", "9.0.0"), vr("CVE-1", "p", "unaffected", "7.0.0", "8.x")}},
	} {
		q := &fakeQuerier{versionRange: tc.rows, alias: [][]any{{"CVE-1", "GHSA-1"}}}
		if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "x", Version: tc.version, Ecosystem: "npm"}))["CVE-1"].Method; got != tc.want {
			t.Errorf("%s in %v: %q, want %q", tc.version, tc.rows, got, tc.want)
		}
	}
}

// The stored rows of cve.org for Junos OS (CVE-2023-22394) and Junos OS Evolved (CVE-2023-44189).
func TestUnreadEndsOfJuniper(t *testing.T) {
	between := func(start, before string) []any { return vr("CVE-1", "p", "affected", start, before) }
	junos := [][]any{
		between("*", "19.3R3-S7"), between("19.4", "19.4R2-S8, 19.4R3-S10"), between("20.1R1", "20.1*"),
		between("20.2", "20.2R3-S6"), between("20.3", "20.3R3-S6"), between("20.4", "20.4R3-S5"),
		between("21.1", "21.1R3-S5"), between("21.2", "21.2R3-S1"), between("21.3", "21.3R3"),
		between("21.4", "21.4R2-S2, 21.4R3"), between("22.1", "22.1R1-S2, 22.1R2, 22.1R3-S1"),
		vr("CVE-1", "p", "unaffected", "*", "18.2R1"),
	}
	evolved := [][]any{
		between("0", "21.4R3-S4-EVO"), between("22.1", "22.1R3-S3-EVO"), between("22.2R1-EVO", "22.2*-EVO"),
		between("22.3", "22.3R2-S2-EVO, 22.3R3-S1-EVO"), between("22.4", "22.4R2-S1-EVO, 22.4R3-EVO"), between("23.2", "23.2R2-EVO"),
	}
	for _, tc := range []struct {
		version, want string
		rows          [][]any
	}{
		{"19.4R1", "version-range:unknown", junos},
		{"20.1R2", "version-range:unknown", junos},
		{"21.1R2", "version-range:lessThan", junos},
		{"21.1R3-S5", "version-range:unknown", junos}, // behind 19.4 and 20.1R1, whose ends are not read,
		{"18.1R3", "", junos},
		{"22.2R2-EVO", "version-range:unknown", evolved},
		{"22.1R2-EVO", "version-range:lessThan", evolved},
		{"22.1R3-S3-EVO", "", evolved},
	} {
		got := cveSet(MatchDependencyMust(t, &fakeQuerier{versionRange: tc.rows}, Dependency{Name: "junos os", Version: tc.version}))["CVE-1"].Method
		if got != tc.want {
			t.Errorf("%s: %q, want %q", tc.version, got, tc.want)
		}
	}
}

func TestARangeWithoutAReadableEndClosesNothing(t *testing.T) {
	const commit = "bbed8d28354e9d1c2f3a4b5c6d7e8f9012345678"
	for _, start := range []string{"0", "", "unspecified", "1.0.0"} {
		for _, r := range []Range{{}, {Before: "*"}, {UpTo: "*"}, {Before: "unspecified"}, {UpTo: "2.0.0, 2.1.0"}, {Before: commit}, {UpTo: commit}, {Before: " "}} {
			r.Start = "0"
			if !StaysOpen("npm", start, []Range{r}) {
				t.Errorf("from %q beside %+v: closed", start, r)
			}
			if StaysOpen("npm", start, []Range{r, {Start: "0", Before: "2.0.0"}}) {
				t.Errorf("from %q beside %+v and a readable range: open", start, r)
			}
		}
	}
	if !StaysOpen("npm", "1.0.0", []Range{{Start: "0", UpTo: "1.0.0"}}) {
		t.Error("a range up to the start closes it")
	}
}

// The cases of the shared table with a second, readable range of the vulnerability. It closes the
// range whose end is not read when it holds its start.
func TestTheTableOfUnreadRanges(t *testing.T) {
	raw, err := os.ReadFile("version/testdata/unread_ranges.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Start, End, Version string
		Beside              *struct{ Start, Before, UpTo string }
		Counts              bool
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range cases {
		if c.Beside == nil {
			continue
		}
		n++
		beside := vr("GHSA-1", "p2", "affected", c.Beside.Start, nil)
		if c.Beside.Before != "" {
			beside[6] = c.Beside.Before
		} else {
			beside[7] = c.Beside.UpTo
		}
		q := &fakeQuerier{versionRange: [][]any{vr("CVE-1", "p", "affected", c.Start, c.End), beside}, alias: [][]any{{"CVE-1", "GHSA-1"}}}
		_, counts := cveSet(MatchDependencyMust(t, q, Dependency{Name: "x", Version: c.Version}))["CVE-1"]
		if counts != c.Counts {
			t.Errorf("%+v beside %+v: counts %v", c, *c.Beside, counts)
		}
		if open := StaysOpen("", c.Start, []Range{{Start: c.Beside.Start, Before: c.Beside.Before, UpTo: c.Beside.UpTo}}); open != c.Counts {
			t.Errorf("%+v beside %+v: open %v", c, *c.Beside, open)
		}
	}
	if n == 0 {
		t.Fatal("no cases")
	}
}

// The record of another CVE closes no end that is not read and shows no gap between branches, however
// the alias table joins the two: Junos 19.4R1 lost CVE-2023-22394 and 21.1R2 lost CVE-2023-44189 so.
func TestOnlyRecordsOfOneVulnerabilitySpeakForEachOther(t *testing.T) {
	for _, tc := range []struct {
		name  string
		alias [][]any
		same  bool
	}{
		{"its own alias", [][]any{{"CVE-1", "GHSA-1"}}, true},
		{"its own alias, and a bulletin for both CVEs", [][]any{{"BDU-1", "CVE-1"}, {"BDU-1", "CVE-2"}, {"CVE-1", "GHSA-1"}}, true},
		{"a bulletin for both CVEs", [][]any{{"BDU-1", "CVE-1"}, {"BDU-1", "CVE-2"}, {"CVE-2", "GHSA-1"}}, false},
		{"a direct link of two CVEs", [][]any{{"CVE-1", "CVE-2"}, {"CVE-2", "GHSA-1"}}, false},
		{"a chain of two records", [][]any{{"CVE-1", "BDU-1"}, {"BDU-1", "GHSA-1"}, {"GHSA-1", "CVE-2"}}, false},
		{"a bulletin that names a CVE of another package", [][]any{{"CVE-1", "GHSA-1"}, {"GHSA-1", "CVE-9"}}, false},
		{"a chain to a CVE of another package", [][]any{{"CVE-1", "BDU-1"}, {"BDU-1", "GHSA-1"}, {"GHSA-1", "CVE-9"}}, false},
	} {
		others := [][]any{vr("BDU-1", "p3", "affected", "1.0", "1.1"), vr("CVE-2", "p4", "affected", "1.0", "1.1")}
		for _, step := range []struct {
			version, ifOther string
			rows             [][]any
		}{
			{"19.5", "version-range:unknown", [][]any{
				vr("CVE-1", "p", "affected", "19.4", "19.6R2-S8, 19.6R3-S10"), vr("CVE-1", "p", "affected", "*", nil), vr("GHSA-1", "p2", "affected", "19.1", "19.4.5"),
			}},
			{"21.1R2", "version-range:lessThan", [][]any{
				vr("CVE-1", "p", "affected", "20.1", "23.4"), vr("GHSA-1", "p2", "affected", "20.1", "20.4"), vr("GHSA-1", "p2", "affected", "23.1", "23.4"),
			}},
		} {
			want := step.ifOther
			if tc.same {
				want = ""
			}
			q := &fakeQuerier{versionRange: append(step.rows, others...), alias: tc.alias}
			if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "junos os", Version: step.version}))["CVE-1"].Method; got != want {
				t.Errorf("%s, %s: %q, want %q", tc.name, step.version, got, want)
			}
		}
	}
}

// The names of the records are read only where such a decision is open.
func TestAliasNamesAreReadOnlyWhereTheyDecide(t *testing.T) {
	q := &fakeQuerier{
		versionRange: [][]any{vr("CVE-1", "p", "affected", "1.0", "2.0"), vr("GHSA-1", "p2", "affected", "1.0", "2.0")},
		alias:        [][]any{{"CVE-1", "GHSA-1"}},
	}
	MatchDependencyMust(t, q, Dependency{Name: "x", Version: "1.5", Ecosystem: "npm"})
	if slices.ContainsFunc(q.queries, func(s string) bool { return strings.Contains(s, "LATERAL") && strings.Contains(s, "CVEAlias") }) {
		t.Fatal("the names were read for a package without an open decision")
	}
}

// Two sources state one span, and the finer one has a branch whose end is not read: 21.1R2 can be
// inside it, so it is no gap.
func TestAnUnreadBranchIsNoGap(t *testing.T) {
	for _, tc := range []struct{ start, end, want string }{{"21.1R1", "21.1*", "version-range:lessThan"}, {"22.1", "22.1*", ""}} {
		q := &fakeQuerier{
			versionRange: [][]any{
				vr("CVE-1", "p", "affected", "20.1", "23.4"),
				vr("GHSA-1", "p2", "affected", "20.1", "20.4"), vr("GHSA-1", "p2", "affected", "23.1", "23.4"), vr("GHSA-1", "p2", "affected", tc.start, tc.end),
			},
			alias: [][]any{{"CVE-1", "GHSA-1"}},
		}
		if got := cveSet(MatchDependencyMust(t, q, Dependency{Name: "junos os", Version: "21.1R2"}))["CVE-1"].Method; got != tc.want {
			t.Errorf("%s to %s: %q, want %q", tc.start, tc.end, got, tc.want)
		}
	}
}

// Only the end of a range is read as the line behind it. As a start and as a listed version, "14.*" is 14.
func TestALineAsStartAndAsVersion(t *testing.T) {
	for _, tc := range []struct {
		version, start string
		end            any
		want           bool
	}{
		{"13.9.0", "14.*", "16.0.0", false},
		{"14.0.0", "14.*", "16.0.0", true},
		{"14.21.3", "14.*", "16.0.0", true},
		{"13.9.0", "14.*", nil, false},
		{"14.21.3", "14.*", nil, true},
		{"15.0.0", "14.*", nil, false},
		{"14.21.3", "14.0", "14.*", true},
		{"15.0.0", "14.0", "14.*", false},
	} {
		q := &fakeQuerier{versionRange: [][]any{vr("CVE-1", "p", "affected", tc.start, tc.end)}}
		if got := len(MatchDependencyMust(t, q, Dependency{Name: "node", Version: tc.version, Ecosystem: "npm"})) > 0; got != tc.want {
			t.Errorf("%+v: %v", tc, got)
		}
	}
}
