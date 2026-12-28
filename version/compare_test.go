package version

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Masterminds/semver/v3"
	pep440 "github.com/aquasecurity/go-pep440-version"
)

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.0.0", "1.0.0", 0, true},
		{"1.0.0", "1.0.1", -1, true},
		{"1.0.1", "1.0.0", 1, true},
		{"2.0.0", "1.9.9", 1, true},
		{"v1.6.3", "v1.7.0", -1, true},
		{"4.17.20", "4.17.21", -1, true},
		{"1.0.0-alpha", "1.0.0", -1, true},
		{"", "1.0.0", 0, false},
		{"latest", "1.0.0", 0, false},
		{"*", "1.0.0", 0, false},
	}
	for _, c := range cases {
		got, ok := Compare("npm", "semver", c.a, c.b)
		if ok != c.ok {
			t.Errorf("Compare(%q,%q) ok=%v want %v", c.a, c.b, ok, c.ok)
			continue
		}
		if ok && got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestComparePEP440(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.0.0", "1.0.0", 0, true},
		{"1.0.0.post1", "1.0.0", 1, true},
		{"1.0.0a1", "1.0.0", -1, true},
		{"2.0.0", "1.9.9", 1, true},
	}
	for _, c := range cases {
		got, ok := Compare("pypi", "pep440", c.a, c.b)
		if ok != c.ok {
			t.Errorf("Compare(%q,%q) ok=%v want %v", c.a, c.b, ok, c.ok)
			continue
		}
		if ok && got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCompareMaven(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		ok   bool
	}{
		{"1.0.0", "1.0.0", 0, true},
		{"1.0-SNAPSHOT", "1.0", -1, true},
		{"1.0", "1.0-SNAPSHOT", 1, true},
		{"2.0", "1.9", 1, true},
	}
	for _, c := range cases {
		got, ok := Compare("maven", "maven", c.a, c.b)
		if ok != c.ok {
			t.Errorf("Compare(%q,%q) ok=%v want %v", c.a, c.b, ok, c.ok)
			continue
		}
		if ok && got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCompareGeneric(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.0.0", "1.0.1", -1},
		{"1.0.1", "1.0.0", 1},
		{"2.0", "1.9", 1},
		{"1.0-1", "1.0-2", -1},
		// A number with a letter suffix is ordered by its number first.
		{"2.37.2", "2.11n", 1},
		{"2.11", "2.11n", -1},
		{"1.0.2k", "1.0.2m", -1},
		{"1.0.2", "1.0.2k", -1},
		{"1.0.10", "1.0.2k", 1},
		{"1.0rc1", "1.0", -1},
		{"2.0b2", "2.0", -1},
		// Letters count without regard to case, and a number behind them as a number.
		{"19.4r1", "19.4R3", -1},
		{"19.4R3", "19.4r3", 0},
		{"19.4R10", "19.4r9", 1},
		{"19.4R3-S9", "19.4R3-S10", -1},
		{"19.4R3-s10", "19.4R3-S9", 1},
		{"19.4R3", "19.4R3-S1", -1},
		{"22.2R2-S1-EVO", "22.2R2-S10-EVO", -1},
		{"1.0-RC1", "1.0-rc2", -1},
	}
	for _, c := range cases {
		got, ok := Compare("deb", "", c.a, c.b)
		if !ok {
			t.Errorf("Compare(%q,%q) ok=false want true", c.a, c.b)
			continue
		}
		if got != c.want {
			t.Errorf("Compare(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestWithin(t *testing.T) {
	cases := []struct {
		version, lower, lt, lte string
		want                    bool
	}{
		{"1.5.0", "1.0.0", "2.0.0", "", true},
		{"2.5.0", "1.0.0", "2.0.0", "", false},
		{"1.0.0", "1.0.0", "", "2.0.0", true},
		{"2.0.0", "1.0.0", "", "2.0.0", true},
		{"2.1.0", "1.0.0", "", "2.0.0", false},
		{"1.5.0", "", "2.0.0", "", true},
		{"1.5.0", "", "", "2.0.0", true},
		{"0.5.0", "1.0.0", "2.0.0", "", false},
	}
	for _, c := range cases {
		got, _ := Within("npm", "semver", c.version, c.lower, c.lt, c.lte)
		if got != c.want {
			t.Errorf("Within(%q, %q, %q, %q)=%v want %v", c.version, c.lower, c.lt, c.lte, got, c.want)
		}
	}
}

// TestWithinPEP440 covers the pypi/django-shaped ranges that had zero coverage:
// real django advisory bounds, patch-in-line, prerelease ordering, and the
// OSV introduced="" (unbounded lower) convention.
func TestWithinPEP440(t *testing.T) {
	cases := []struct {
		name                    string
		version, lower, lt, lte string
		want                    bool
	}{
		{"4.2.16 in [4.2,4.2.17)", "4.2.16", "4.2", "4.2.17", "", true},
		{"4.2.17 fixed, excluded", "4.2.17", "4.2", "4.2.17", "", false},
		{"4.2.1 in [4.2.0,4.2.17)", "4.2.1", "4.2.0", "4.2.17", "", true},
		{"5.0.9 in [5.0,5.0.10)", "5.0.9", "5.0", "5.0.10", "", true},
		{"5.0.10 fixed, excluded", "5.0.10", "5.0", "5.0.10", "", false},
		{"5.1.3 in [5.1,5.1.4)", "5.1.3", "5.1", "5.1.4", "", true},
		{"3.2.25 below 4.2 line", "3.2.25", "4.2", "4.2.17", "", false},
		{"unbounded lower <4.2.20", "4.2.19", "", "4.2.20", "", true},
		{"prerelease 6.0rc1 < 6.0 lower", "6.0rc1", "6.0", "6.0.5", "", false},
		{"prerelease 6.1b1 in [6.0,6.2)", "6.1b1", "6.0", "6.2", "", true},
	}
	for _, c := range cases {
		got, ok := Within("pypi", "pep440", c.version, c.lower, c.lt, c.lte)
		if !ok {
			t.Errorf("%s: Within returned ok=false (unparsed PEP 440)", c.name)
			continue
		}
		if got != c.want {
			t.Errorf("%s: Within(pypi,%q,%q,%q,%q)=%v want %v", c.name, c.version, c.lower, c.lt, c.lte, got, c.want)
		}
	}
}

// A bound that is not valid semver (a four-part gem version) used to be compared as a
// string, so "1.19.4" < "1.6.7.1" and nokogiri 1.19.4 matched a range ending at 1.6.7.1.
func TestWithinOrdersFourPartVersionsNumerically(t *testing.T) {
	cases := []struct {
		version, lower, lt string
		wantIn, wantOK     bool
	}{
		{"1.19.4", "1.6.0", "1.6.7.1", false, true},
		{"1.6.7.0", "1.6.0", "1.6.7.1", true, true},
		{"1.6.7.1", "1.6.0", "1.6.7.1", false, true},
		{"1.5.9", "1.6.0.rc1", "1.6.7.1", false, true},
		{"1.6.0.rc2", "1.6.0.rc1", "1.6.7.1", true, true},
	}
	for _, c := range cases {
		in, ok := Within("rubygems", "semver", c.version, c.lower, c.lt, "")
		if in != c.wantIn || ok != c.wantOK {
			t.Errorf("Within(%s in [%s,%s)) = (%v,%v), want (%v,%v)", c.version, c.lower, c.lt, in, ok, c.wantIn, c.wantOK)
		}
	}
}

// What cannot be parsed at all is inconclusive, never ordered as text.
func TestWithinNeverOrdersAnUnparseableBoundAsText(t *testing.T) {
	in, ok := Within("npm", "semver", "1.19.4", "", "a060c15ef87e0f0e72974c7c0e57fe811bbd06a2", "")
	if in || ok {
		t.Fatalf("a git commit bound is inconclusive, got (%v,%v)", in, ok)
	}
}

// genericSegmentCorpus is the shared corpus for the ordering property tests:
// numeric, alpha, empty, mixed, leading-zero, and int64-overflowing numeric
// segments (parseNumeric returns ok=false for those, so the numeric path is skipped).
func genericSegmentCorpus() []string {
	return []string{
		"", "0", "1", "2", "9", "10", "999",
		"00", "01", "007",
		"9223372036854775807",     // max int64
		"9223372036854775808",     // max int64 + 1, overflows
		"99999999999999999999999", // overflows int64
		"a", "b", "z", "A", "B", "alpha", "beta", "rc", "RC",
		"1a", "a1", "0a", "1a2", "12a34", "A1", "S9", "S10", "s10", "1R3", "1r10",
	}
}

// TestCompareSegmentAntisymmetry checks the generic per-segment ordering is
// reflexive, antisymmetric, and always in {-1,0,1}.
func TestCompareSegmentAntisymmetry(t *testing.T) {
	for _, a := range genericSegmentCorpus() {
		if got := compareSegment(a, a); got != 0 {
			t.Errorf("compareSegment(%q,%q)=%d, want 0", a, a, got)
		}
		for _, b := range genericSegmentCorpus() {
			ab := compareSegment(a, b)
			if ab < -1 || ab > 1 {
				t.Errorf("compareSegment(%q,%q)=%d, want value in {-1,0,1}", a, b, ab)
			}
			if ab != -compareSegment(b, a) {
				t.Errorf("compareSegment(%q,%q)=%d but compareSegment(%q,%q)=%d; not antisymmetric",
					a, b, ab, b, a, compareSegment(b, a))
			}
		}
	}
}

// genericVersionCorpus builds whole version strings from the segment corpus plus
// compound versions of mixed lengths and kinds (including uneven lengths, which
// exercise the empty-segment special cases).
func genericVersionCorpus() []string {
	versions := []string{""}
	versions = append(versions, genericSegmentCorpus()...)
	versions = append(versions,
		"1.0", "1.0.0", "1.0.1", "2.0", "1.9", "0.0.0", "0.0.0.0.0",
		"1.0-1", "1.0-2", "1.0.1-alpha", "1.0.1-alpha.1", "1.0.0-rc1",
		"1.0.0+build", "1.0.0-alpha+001", "1.2.3.4",
		"007.1", "99999999999999999999999.0", "1.alpha", "alpha.1",
		"1.1a", "10.0", "9.0",
	)
	return versions
}

// segmentSequencesEqual reports whether two version strings split into segment
// sequences that are elementwise equal under compareSegment (missing trailing
// segments compare as ""), the condition compareGeneric's zero result encodes.
func segmentSequencesEqual(a, b string) bool {
	sa := splitVersion(a)
	sb := splitVersion(b)
	maxLen := len(sa)
	if len(sb) > maxLen {
		maxLen = len(sb)
	}
	for i := 0; i < maxLen; i++ {
		var pa, pb string
		if i < len(sa) {
			pa = sa[i]
		}
		if i < len(sb) {
			pb = sb[i]
		}
		if compareSegment(pa, pb) != 0 {
			return false
		}
	}
	return true
}

// TestCompareGenericTotalOrder checks the generic fallback is a total preorder
// over the corpus: always parseable, reflexive, antisymmetric, always in
// {-1,0,1}, and a zero result means the split segment sequences are elementwise
// equal under compareSegment.
func TestCompareGenericTotalOrder(t *testing.T) {
	for _, a := range genericVersionCorpus() {
		if ab, ok := compareGeneric(a, a); !ok || ab != 0 {
			t.Errorf("compareGeneric(%q,%q)=(%d,%v), want (0,true)", a, a, ab, ok)
		}
		for _, b := range genericVersionCorpus() {
			ab, okAB := compareGeneric(a, b)
			if !okAB {
				t.Errorf("compareGeneric(%q,%q) ok=false, want true", a, b)
				continue
			}
			if ab < -1 || ab > 1 {
				t.Errorf("compareGeneric(%q,%q)=%d, want value in {-1,0,1}", a, b, ab)
			}
			ba, okBA := compareGeneric(b, a)
			if !okBA {
				t.Errorf("compareGeneric(%q,%q) ok=false, want true", b, a)
				continue
			}
			if ab != -ba {
				t.Errorf("compareGeneric(%q,%q)=%d but compareGeneric(%q,%q)=%d; not antisymmetric",
					a, b, ab, b, a, ba)
			}
			if ab == 0 && !segmentSequencesEqual(a, b) {
				t.Errorf("compareGeneric(%q,%q)=0 but segments differ under compareSegment", a, b)
			}
		}
	}
}

// TestCompareGenericTransitive completes the total-preorder claim above:
// a<=b and b<=c must give a<=c, and a==b, b==c must give a==c. Overflowing
// numeric segments fall into the lexical branch, which is where a broken
// ordering would show up first.
func TestCompareGenericTransitive(t *testing.T) {
	corpus := genericVersionCorpus()
	cmp := make(map[[2]string]int, len(corpus)*len(corpus))
	for _, a := range corpus {
		for _, b := range corpus {
			c, _ := compareGeneric(a, b)
			cmp[[2]string{a, b}] = c
		}
	}
	for _, a := range corpus {
		for _, b := range corpus {
			ab := cmp[[2]string{a, b}]
			if ab > 0 {
				continue
			}
			for _, c := range corpus {
				bc := cmp[[2]string{b, c}]
				if bc > 0 {
					continue
				}
				ac := cmp[[2]string{a, c}]
				if ac > 0 {
					t.Errorf("not transitive: %q<=%q and %q<=%q but compareGeneric(%q,%q)=%d", a, b, b, c, a, c, ac)
				}
				if ab == 0 && bc == 0 && ac != 0 {
					t.Errorf("equality not transitive: %q==%q==%q but compareGeneric(%q,%q)=%d", a, b, c, a, c, ac)
				}
			}
		}
	}
}

func TestWithinUsesTheDistributionScheme(t *testing.T) {
	for _, tc := range []struct {
		eco, v, lt string
		want       bool
	}{
		{"alpine", "1.2.5-r12", "1.2.5-r9", false},
		{"alpine", "1.2.5-r8", "1.2.5-r9", true},
		{"debian", "1:2.36-9+deb12u10", "1:2.36-9+deb12u9", false},
		{"debian", "2.36-9+deb12u4", "2.36-9+deb12u10", true},
		{"debian", "1.34+dfsg-1.2+deb12u1", "1.34+dfsg-1.2+deb12u1", false},
		{"redhat", "3.0.7-27.el9", "3.0.7-3.el9", false},
	} {
		got, _ := Within(tc.eco, "ECOSYSTEM", tc.v, "", tc.lt, "")
		if got != tc.want {
			t.Errorf("Within(%s, %s < %s) = %v, want %v", tc.eco, tc.v, tc.lt, got, tc.want)
		}
	}
}

// An Arch package version is ordered by libalpm's vercmp, not by splitting on
// dots and dashes: the epoch outranks the version, and pkgrel breaks a tie.
func TestWithinUsesLibalpmForArch(t *testing.T) {
	cases := []struct {
		version, lessThan string
		want              bool
	}{
		{"9.0.1224-1", "9.0.1225-1", true},
		{"9.0.1225-1", "9.0.1225-1", false},
		{"9.0.1225-1", "9.0.1225-2", true},
		{"1.3.1-2", "1:1.0-1", true},
		{"1:1.0-1", "1.3.1-2", false},
		{"6.12.1.arch1-1", "6.12.2.arch1-1", true},
	}
	for _, c := range cases {
		got, ok := Within("arch", "", c.version, "", c.lessThan, "")
		if !ok || got != c.want {
			t.Errorf("Within(arch, %q < %q) = %v, %v; want %v", c.version, c.lessThan, got, ok, c.want)
		}
	}
}

// An Amazon Linux build is ordered by rpm's vercmp with the epoch first, and
// the .amzn2023.0.N dist tag is part of the release: 0.10 is after 0.9.
func TestWithinUsesRpmForAmazon(t *testing.T) {
	cases := []struct {
		version, lessThan string
		want              bool
	}{
		{"3.0.8-1.amzn2023.0.1", "3.0.8-1.amzn2023.0.5", true},
		{"3.0.8-1.amzn2023.0.5", "3.0.8-1.amzn2023.0.5", false},
		{"3.0.8-1.amzn2023.0.10", "3.0.8-1.amzn2023.0.9", false},
		{"3.0.8-1.amzn2023.0.1", "3.2.2-1.amzn2023.0.1", true},
		{"3.0.8-1.amzn2023.0.1", "1:3.0.8-1.amzn2023.0.1", true},
		{"1:3.0.8-1.amzn2023.0.1", "3.2.2-1.amzn2023.0.1", false},
		{"1:3.2.2-1.amzn2023.0.1", "1:3.2.2-1.amzn2023.0.2", true},
		{"6.1.19-30.43.amzn2023", "6.1.25-37.47.amzn2023", true},
	}
	for _, c := range cases {
		got, ok := Within("amazon", "rpm", c.version, "", c.lessThan, "")
		if !ok || got != c.want {
			t.Errorf("Within(amazon, %q < %q) = %v, %v; want %v", c.version, c.lessThan, got, ok, c.want)
		}
	}
}

// Actions are named by tag (v44.0.0) and their advisories by number (44.0.0).
func TestGenericReadsALeadingV(t *testing.T) {
	for _, c := range []struct {
		installed, from, before, upTo string
		want                          bool
	}{
		{"v44.0.0", "0", "46.0.1", "", true},
		{"v44", "", "", "45.0.7", true},
		{"44.0.0", "v1.0.0", "v46.0.1", "", true},
		{"v46.0.1", "0", "46.0.1", "", false},
		{"v3.9", "4.0.0", "4.1.3", "", false},
	} {
		if in, ok := Within("github", "", c.installed, c.from, c.before, c.upTo); in != c.want || !ok {
			t.Errorf("%+v: %v, %v", c, in, ok)
		}
	}
	if c, ok := Compare("", "custom", "v1.2.3", "1.2.3"); c != 0 || !ok {
		t.Errorf("v1.2.3 against 1.2.3 = %d, %v", c, ok)
	}
	if c, _ := Compare("", "custom", "vista", "1.0"); c <= 0 {
		t.Errorf("a word that starts with v is no number: %d", c)
	}
}

func TestGoPseudoVersionAgainstOneWithoutItsCommit(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"v0.0.0-20250529193227-8c0322c04232", "0.0.0-20260617103935", -1},
		{"0.0.0-20260617103935-d3c1cc64b1ae", "0.0.0-20260617103935", 0},
		{"0.0.0-20260923161859-59f28a4bed06", "0.0.0-20260617103935", 1},
		{"v1.80.0-v2.20.0.20240703114320-637f441a7d12", "1.80.0-v2.20.0.20251208091519", -1},
		{"v1.80.0-v2.20.0.20260216092519-feab8e1fa371", "1.80.0-v2.20.0.20251208091519", 1},
		// Both with their commit, another base, or a release: the rules of semver.
		{"0.0.0-20250529193227-8c0322c04232", "0.0.0-20260617103935-d3c1cc64b1ae", -1},
		{"0.0.1-0.20250529193227-8c0322c04232", "0.0.0-20260617103935", 1},
		{"0.0.0", "0.0.0-20260617103935", 1},
	} {
		if got, ok := Compare("go", "", c.a, c.b); got != c.want || !ok {
			t.Errorf("%s against %s: %d %v, want %d", c.a, c.b, got, ok, c.want)
		}
		if got, ok := Compare("go", "", c.b, c.a); got != -c.want || !ok {
			t.Errorf("%s against %s: %d %v, want %d", c.b, c.a, got, ok, -c.want)
		}
	}
}

// The order of releases that carry letters. The table is shared with the database and the firewall, so
// change them together.
func TestTheOrderOfLetters(t *testing.T) {
	testOrderTable(t, "testdata/letter_order.json")
}

// Versions that the reader of their type refuses get the generic order. The hyphen makes a semver
// pre-release, and semver itself compares that as text: "beta10" comes before "beta9".
func TestTheOrderWithoutAReader(t *testing.T) {
	testOrderTable(t, "testdata/fallback_order.json")
	for _, v := range []string{"unspecified", "n/a", "1.0 or later", "*", "S9"} {
		if c, ok := Compare("pypi", "", "1.0", v); ok {
			t.Errorf("1.0 against %q: %d, want no answer", v, c)
		}
	}
	for _, eco := range []string{"pypi", "npm"} {
		if c, ok := Compare(eco, "", "20230721a", "20240101b1"); !ok || c != -1 {
			t.Errorf("%s: two days with a letter: %d, %v, want -1", eco, c, ok)
		}
		for _, commit := range []string{"9fceb02", "9fceb02d0ae598e9"} {
			for _, v := range []string{"2.0", "1.0.0", commit} {
				if c, ok := Compare(eco, "", v, commit); ok {
					t.Errorf("%s: %q against the commit %s: %d, want no answer", eco, v, commit, c)
				}
			}
		}
		// The letters are the same, whatever separates them from the number.
		for _, c := range []struct {
			a, b string
			want int
		}{{"release-2.0", "release1.0", 1}, {"release-1.0", "release1.0", 0}, {"release-1.9", "release-1.10", -1}} {
			if got, ok := Compare(eco, "", c.a, c.b); !ok || got != c.want {
				t.Errorf("%s: %q %q: %d, %v, want %d", eco, c.a, c.b, got, ok, c.want)
			}
		}
	}
}

// The table of the database, copied unchanged. "unread" says that the reader of the type gives no
// answer and the generic order decides.
func TestTheOrderOfTheDatabase(t *testing.T) {
	raw, err := os.ReadFile("testdata/sql_letter_order.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Type, Left, Right string
		Expected          any
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("%d cases, %v", len(cases), err)
	}
	readers := map[string]func(string) bool{
		"pep440": func(v string) bool { _, err := pep440.Parse(v); return err == nil },
		"semver": func(v string) bool { _, err := semver.NewVersion(v); return err == nil },
	}
	for _, c := range cases {
		want, unread := 0, c.Expected == "unread"
		if unread {
			want, _ = compareGeneric(c.Left, c.Right)
			if want != -1 {
				t.Errorf("generic %q %q: %d", c.Left, c.Right, want)
			}
		} else {
			want = int(c.Expected.(float64))
		}
		if read := readers[c.Type]; read != nil && (read(c.Left) && read(c.Right)) == unread {
			t.Errorf("%s %q %q: read %v", c.Type, c.Left, c.Right, unread)
		}
		if got, ok := Compare("", c.Type, c.Left, c.Right); !ok || got != want {
			t.Errorf("%s %q %q: %d, %v, want %d", c.Type, c.Left, c.Right, got, ok, want)
		}
	}
}

func testOrderTable(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		A, B, Type string // no type: the generic order
		Order      int
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("%d cases, %v", len(cases), err)
	}
	for _, c := range cases {
		if got, ok := Compare("", c.Type, c.A, c.B); !ok || got != c.Order {
			t.Errorf("%q %q: %d, %v, want %d", c.A, c.B, got, ok, c.Order)
		}
	}
}

// Rocky Linux writes the architecture behind the build that has the fix.
func TestAnArchitectureIsNoPartOfAnRpmVersion(t *testing.T) {
	for _, c := range []struct {
		version, lessThan string
		want              bool
	}{
		{"2.32.1-50.el8_10", "0:2.32.1-50.el8_10.aarch64", false},
		{"2.32.1-50.el8_10.x86_64", "0:2.32.1-50.el8_10.aarch64", false},
		{"2.32.1-49.el8_10", "0:2.32.1-50.el8_10.aarch64", true},
		{"2.32.1-49.el8_10.x86_64", "2.32.1-50.el8_10", true},
		{"1.3-8.module+el8.10.0+1616+fc96bc48", "0:1.3-8.module+el8.10.0+1616+fc96bc48.noarch", false},
	} {
		if got, ok := Within("rocky", "rpm", c.version, "", c.lessThan, ""); !ok || got != c.want {
			t.Errorf("Within(rocky, %q < %q) = %v, %v; want %v", c.version, c.lessThan, got, ok, c.want)
		}
	}
}
