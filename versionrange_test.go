package match

import (
	"strings"
	"testing"
)

func sp(s string) *string { return &s }

// ar builds an affected/unaffected row for evaluateProduct tests.
func ar(status, versionType, version, lessThan, lessThanOrEqual string) affRow {
	return affRow{
		status:          status,
		versionType:     versionType,
		version:         version,
		lessThan:        lessThan,
		lessThanOrEqual: lessThanOrEqual,
	}
}

func TestEvaluateProduct(t *testing.T) {
	cases := []struct {
		name        string
		installed   string
		eco         string
		rows        []affRow
		wantVerdict prodVerdict
		wantMethod  string
	}{
		// ── exact / range / unaffected (parity with the old per-row tests) ──
		{"below lessThan", "1.5.0", "npm", []affRow{ar("affected", "semver", "", "2.0.0", "")}, prodSpecific, "version-range:lessThan"},
		{"at lessThan exclusive", "2.0.0", "npm", []affRow{ar("affected", "semver", "", "2.0.0", "")}, prodNone, ""},
		{"above lessThan", "3.0.0", "npm", []affRow{ar("affected", "semver", "", "2.0.0", "")}, prodNone, ""},
		{"at lessThanOrEqual inclusive", "2.0.0", "npm", []affRow{ar("affected", "semver", "", "", "2.0.0")}, prodSpecific, "version-range:lessThanOrEqual"},
		{"exact version", "1.0.0", "npm", []affRow{ar("affected", "semver", "1.0.0", "", "")}, prodSpecific, "version-range:exact"},
		{"unaffected range covers installed", "1.0.0", "npm", []affRow{ar("unaffected", "semver", "1.0.0", "9.9.9", "")}, prodUnaffected, ""},
		{"empty installed matches nothing", "", "npm", []affRow{ar("affected", "semver", "1.0.0", "", "")}, prodNone, ""},
		{"unparseable falls back to string exact", "not-semver", "npm", []affRow{ar("affected", "semver", "not-semver", "", "")}, prodSpecific, "version-range:exact"},
		{"generic numeric ordering", "1.2.9", "deb", []affRow{ar("affected", "generic", "", "1.2.10", "")}, prodSpecific, "version-range:lessThan"},

		// ── Rule 2: wildcard is a valid all-versions match ──
		{"wildcard affected matches all", "5.0.0", "npm", []affRow{ar("affected", "semver", "*", "", "")}, prodWildcard, "version-range:wildcard"},

		// ── lower-bound (introduced) gating ──
		{"below introduced lower bound", "1.0.0", "npm", []affRow{ar("affected", "semver", "2.0.0", "3.0.0", "")}, prodNone, ""},
		{"within introduced..lessThan", "2.5.0", "npm", []affRow{ar("affected", "semver", "2.0.0", "3.0.0", "")}, prodSpecific, "version-range:lessThan"},
		{"zero lower bound is unbounded", "0.5.0", "npm", []affRow{ar("affected", "semver", "0", "1.0.0", "")}, prodSpecific, "version-range:lessThan"},

		// ── unaffected from X on (a distribution ruling a CVE out for its package) ──
		{"unaffected-from covers a later version", "157.0.1-1", "arch", []affRow{ar("unaffected", "arch", "85.0.2-1", "*", "")}, prodUnaffected, ""},
		{"unaffected-from covers X itself", "85.0.2-1", "arch", []affRow{ar("unaffected", "arch", "85.0.2-1", "*", "")}, prodUnaffected, ""},
		{"unaffected-from does not cover an older version", "84.0-1", "arch", []affRow{ar("unaffected", "arch", "85.0.2-1", "*", "")}, prodNone, ""},
		{"unaffected-from uses the epoch", "1:1.0-1", "arch", []affRow{ar("unaffected", "arch", "2.0-1", "*", "")}, prodUnaffected, ""},

		// ── Amazon Linux: rows hold the fixed epoch:version-release ──
		{"amazon below the fixed build", "3.0.8-1.amzn2023.0.1", "amazon", []affRow{ar("affected", "rpm", "0", "3.0.8-1.amzn2023.0.5", "")}, prodSpecific, "version-range:lessThan"},
		{"amazon at the fixed build", "3.0.8-1.amzn2023.0.5", "amazon", []affRow{ar("affected", "rpm", "0", "3.0.8-1.amzn2023.0.5", "")}, prodNone, ""},
		{"amazon past the fixed build", "3.0.8-1.amzn2023.0.10", "amazon", []affRow{ar("affected", "rpm", "0", "3.0.8-1.amzn2023.0.9", "")}, prodNone, ""},
		{"amazon fixed on a later upstream branch", "8.0.1-1.amzn2023.0.1", "amazon", []affRow{ar("affected", "rpm", "0", "8.5.0-1.amzn2023.0.1", "")}, prodSpecific, "version-range:lessThan"},
		{"amazon epoch install below the epoch fix", "1:3.0.8-1.amzn2023.0.1", "amazon", []affRow{ar("affected", "rpm", "0", "1:3.0.8-1.amzn2023.0.4", "")}, prodSpecific, "version-range:lessThan"},
		{"amazon epoch install at the epoch fix", "1:3.0.8-1.amzn2023.0.4", "amazon", []affRow{ar("affected", "rpm", "0", "1:3.0.8-1.amzn2023.0.4", "")}, prodNone, ""},

		// ── segment wildcards ──
		{"segment wildcard 8.x matches 8.3.1", "8.3.1", "npm", []affRow{ar("affected", "semver", "8.x", "", "")}, prodSpecific, "version-range:segwild"},
		{"segment wildcard 8.x rejects 9.0.0", "9.0.0", "npm", []affRow{ar("affected", "semver", "8.x", "", "")}, prodNone, ""},

		// ── CVE 5.1 precedence: exact-unaffected beats range-affected ──
		{"exact unaffected overrides affected range", "2.5.0", "npm",
			[]affRow{ar("affected", "semver", "", "3.0.0", ""), ar("unaffected", "semver", "2.5.0", "", "")}, prodUnaffected, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			gotV, gotM, _ := evaluateProduct(c.installed, c.eco, c.rows)
			if gotV != c.wantVerdict || gotM != c.wantMethod {
				t.Fatalf("evaluateProduct(%q) = (%v,%q), want (%v,%q)", c.installed, gotV, gotM, c.wantVerdict, c.wantMethod)
			}
		})
	}
}

// CVE 5.1 changes[]: a version past an in-range fix step is no longer affected.
func TestEffectiveRowStatusChanges(t *testing.T) {
	row := affRow{
		status: "affected", versionType: "semver", version: "1.0.0", lessThan: "3.0.0",
		changes: []verChange{{at: "2.0.0", status: "unaffected"}},
	}
	if got := effectiveRowStatus("2.5.0", "npm", row); got != "unaffected" {
		t.Fatalf("post-fix 2.5.0 effective status = %q, want unaffected", got)
	}
	if got := effectiveRowStatus("1.5.0", "npm", row); got != "affected" {
		t.Fatalf("pre-fix 1.5.0 effective status = %q, want affected", got)
	}
}

// evaluateCVE folds products: any affected wins; drop only when every product
// with data agrees unaffected; inconclusive stays as a coarse "unknown".
func TestEvaluateCVE(t *testing.T) {
	cd := func(products ...[]affRow) *cveData {
		c := &cveData{products: map[string][]affRow{}}
		for i, p := range products {
			id := string(rune('a' + i))
			c.productOrder = append(c.productOrder, id)
			c.products[id] = p
		}
		return c
	}

	t.Run("any affected product wins", func(t *testing.T) {
		v, _, _ := evaluateCVE("2.5.0", "npm", cd(
			[]affRow{ar("unaffected", "semver", "2.5.0", "", "")},
			[]affRow{ar("affected", "semver", "", "3.0.0", "")},
		))
		if v != cveSpecific {
			t.Fatalf("verdict = %v, want cveSpecific", v)
		}
	})

	t.Run("all-unaffected drops", func(t *testing.T) {
		v, _, _ := evaluateCVE("2.5.0", "npm", cd(
			[]affRow{ar("unaffected", "semver", "2.5.0", "", "")},
		))
		if v != cveDrop {
			t.Fatalf("verdict = %v, want cveDrop", v)
		}
	})

	t.Run("inconclusive stays as unknown", func(t *testing.T) {
		v, _, _ := evaluateCVE("5.0.0", "npm", cd(
			[]affRow{ar("affected", "semver", "", "2.0.0", "")}, // installed above range
		))
		if v != cveUnknown {
			t.Fatalf("verdict = %v, want cveUnknown", v)
		}
	})
}

func TestBuildRangeString(t *testing.T) {
	cases := []struct {
		versionValue, lessThan, lessThanOrEqual *string
		want                                    string
	}{
		{sp("1.0.0"), sp("2.0.0"), nil, ">=1.0.0, <2.0.0"},
		{nil, nil, sp("3.0.0"), "<=3.0.0"},
		{sp("1.0.0"), nil, nil, ">=1.0.0"},
		{nil, nil, nil, ""},
		{sp("*"), sp("2.0.0"), nil, "<2.0.0"}, // wildcard lower dropped
		{sp("0"), sp("2.0.0"), nil, "<2.0.0"}, // zero lower dropped
	}
	for _, c := range cases {
		if got := buildRangeString(c.versionValue, c.lessThan, c.lessThanOrEqual); got != c.want {
			t.Errorf("buildRangeString = %q, want %q", got, c.want)
		}
	}
}

// A version inside several ranges is answered with the one that ends first, in
// whatever order the rows come.
func TestEvaluateProductNamesTheNearestFix(t *testing.T) {
	near, far := ar("affected", "semver", "1.0.0", "1.8.4", ""), ar("affected", "semver", "0", "2.3.0", "")
	for _, rows := range [][]affRow{{near, far}, {far, near}} {
		if v, _, rng := evaluateProduct("1.5.0", "npm", rows); v != prodSpecific || !strings.HasSuffix(rng, "<1.8.4") {
			t.Errorf("%v %q", v, rng)
		}
		if v, _, rng := evaluateProduct("2.0.0", "npm", rows); v != prodSpecific || !strings.HasSuffix(rng, "<2.3.0") {
			t.Errorf("past the near fix: %v %q", v, rng)
		}
	}
	if endsBefore("npm", "semver", "next-release", "2.3.0") {
		t.Error("a bound that cannot be compared is not known to end first")
	}
}

// "From X, no end" says nothing about the versions before X.
func TestEvaluateProductBeforeAnOpenRange(t *testing.T) {
	from2 := ar("affected", "semver", "2.0.0", "*", "")
	branch := ar("affected", "semver", "1.0.0", "1.5.0", "")
	const commit = "bbed8d28354e0a1b2c3d4e5f60718293a4b5c6d7"
	for _, c := range []struct {
		name, installed, eco string
		rows                 []affRow
		want                 prodVerdict
	}{
		{"before the start", "1.9.9", "npm", []affRow{from2}, prodUnaffected},
		{"at the start", "2.0.0", "npm", []affRow{from2}, prodWildcard},
		{"after the start", "9.0.0", "npm", []affRow{from2}, prodWildcard},
		{"in another range", "1.2.0", "npm", []affRow{from2, branch}, prodSpecific},
		{"in another range, listed first", "1.2.0", "npm", []affRow{branch, from2}, prodSpecific},
		{"between the ranges", "1.7.0", "npm", []affRow{branch, from2}, prodUnaffected},
		{"named exactly", "1.7.0", "npm", []affRow{from2, ar("affected", "semver", "1.7.0", "", "")}, prodSpecific},
		{"in the first of two open ranges", "2.5.0", "npm", []affRow{from2, ar("affected", "semver", "3.0.0", "*", "")}, prodWildcard},
		{"beside a bare wildcard", "1.0.0", "npm", []affRow{from2, ar("affected", "semver", "*", "", "")}, prodWildcard},
		{"from zero", "1.0.0", "npm", []affRow{ar("affected", "semver", "0", "*", "")}, prodWildcard},
		{"a pre-release of zero, from zero", "0.0.0-alpha", "npm", []affRow{ar("affected", "semver", "0", "*", "")}, prodWildcard},
		{"from a zero with a pre-release", "0.0.0-alpha", "crates.io", []affRow{ar("affected", "semver", "0.0.0-0", "*", "")}, prodWildcard},
		{"in a branch that starts the range", "1.2.7", "npm", []affRow{ar("affected", "semver", "1.2.x", "*", "")}, prodWildcard},
		{"before a branch that starts the range", "1.1.9", "npm", []affRow{ar("affected", "semver", "1.2.x", "*", "")}, prodUnaffected},
		{"installed cannot be compared", "main", "npm", []affRow{from2}, prodWildcard},
		{"start cannot be compared", "1.0.0", "npm", []affRow{ar("affected", "semver", "next", "*", "")}, prodWildcard},
		{"start is a commit", "1.0.0", "npm", []affRow{ar("affected", "git", commit, "*", "")}, prodWildcard},
		{"start is a commit without its type", "1.0.0", "npm", []affRow{ar("affected", "", commit, "*", "")}, prodWildcard},
		{"start is a short commit", "1.0.0", "npm", []affRow{ar("affected", "", "7e1a2b3", "*", "")}, prodWildcard},
		{"another row is a constraint", "1.2.0", "npm", []affRow{from2, ar("affected", "semver", "< 1.5.0", "", "")}, prodNone},
		{"another row is two constraints", "1.2.0", "npm", []affRow{from2, ar("affected", "semver", ">= 1.0, < 1.5.0", "", "")}, prodNone},
		{"another row is n/a", "1.2.0", "npm", []affRow{from2, ar("affected", "semver", "n/a", "", "")}, prodNone},
		{"another row is a commit", "1.2.0", "npm", []affRow{from2, ar("affected", "", commit, "", "")}, prodNone},
		{"another row is a short commit", "1.2.0", "debian", []affRow{from2, ar("affected", "", "7e1a2b3", "", "")}, prodNone},
		{"another row is a constraint, Debian", "1.2.0", "debian", []affRow{from2, ar("affected", "", "< 1.5.0", "", "")}, prodNone},
		{"another row is 0", "1.2.0", "npm", []affRow{from2, ar("affected", "semver", "0", "", "")}, prodNone},
		{"another row names another version", "1.2.0", "npm", []affRow{from2, ar("affected", "semver", "= 1.5.0", "", "")}, prodUnaffected},
		{"another row that is not affected cannot be read", "1.2.0", "npm", []affRow{from2, ar("unaffected", "semver", "n/a", "", "")}, prodUnaffected},
		{"another range cannot be compared", "1.0.0", "npm", []affRow{from2, ar("affected", "semver", "0", "next", "")}, prodNone},
		{"Debian epoch before the start", "2.0-1", "debian", []affRow{ar("affected", "deb", "1:1.0-1", "*", "")}, prodUnaffected},
	} {
		if got, _, _ := evaluateProduct(c.installed, c.eco, c.rows); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	cd := &cveData{products: map[string][]affRow{"p": {from2}}, productOrder: []string{"p"}}
	if v, m, _ := evaluateCVE("1.0.0", "npm", cd); v != cveDrop {
		t.Errorf("a record with only this range is no finding, not an unknown one: %v %s", v, m)
	}
}
