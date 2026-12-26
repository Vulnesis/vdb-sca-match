package version

import (
	"slices"
	"strings"
	"testing"
)

const (
	commitA = "c45d7c49ea75133e52ab22a8e9e13173938e36ff"
	commitB = "74ea7cf7a6a27a4eeb2ae24e162bcc942a6706d5"
)

func TestIsCommitHash(t *testing.T) {
	for _, eco := range []string{"npm", "pypi", "PyPI", "cargo", "crates.io", "nuget", "rubygems", "maven", "packagist", "composer", "pub", "hex", "go", "golang"} {
		if !IsCommitHash(eco, commitA) || !IsCommitHash(eco, strings.Repeat("0a", 32)) {
			t.Errorf("%s: a full commit is taken for a release", eco)
		}
	}
	for _, eco := range []string{"git", "github-actions", "github", "oss-fuzz", "docker", "oci", "nix", "debian", "unheard-of", ""} {
		if IsCommitHash(eco, commitA) {
			t.Errorf("%s: a commit can be a release there", eco)
		}
	}
	for _, v := range []string{
		strings.Repeat("20261224", 5),        // 40 digits
		"37b1488415",                         // short hash
		"v0.0.0-20210101000000-abcdefabcdef", // Go pseudo-version
		"1.0.0+" + commitA,                   // version with build data
		"dev-" + commitA, "1.2.3", "*", "",
	} {
		for _, eco := range []string{"npm", "pypi", "go", "packagist"} {
			if IsCommitHash(eco, v) {
				t.Errorf("%s: %q is not a bare commit", eco, v)
			}
		}
	}
}

func TestPickIgnoresCommits(t *testing.T) {
	day := func(n int64) *int64 { ms := n * 86400000; return &ms }
	releases := []Candidate{
		{Version: "2.31.0", PublishedAtMs: day(100), Exposed: true},
		{Version: "2.32.0", PublishedAtMs: day(200)},
		{Version: "2.33.0", PublishedAtMs: day(300)},
	}
	for _, eco := range []string{"pypi", "npm", "maven", "rubygems", "packagist"} {
		want := Pick(eco, "2.31.0", releases)
		got := Pick(eco, "2.31.0", append([]Candidate{{Version: commitA}, {Version: commitB}}, releases...))
		if got.Latest != want.Latest || got.Safest != want.Safest || got.Stable != want.Stable || got.Parity != want.Parity ||
			got.Orderable != want.Orderable || got.RollingPrevSemver != want.RollingPrevSemver ||
			!slices.Equal(got.Rolling, want.Rolling) || !slices.Equal(got.RollingPrevDay, want.RollingPrevDay) {
			t.Errorf("%s: commits changed the picks\n got %+v\nwant %+v", eco, got, want)
		}
		if !got.Orderable || got.Latest != "2.33.0" {
			t.Errorf("%s: %+v", eco, got)
		}
		// Only commits are clean: there is nothing to pick.
		if p := Pick(eco, "2.31.0", []Candidate{releases[0], {Version: commitA}}); p.Latest+p.Safest+p.Stable != "" || p.Parity != "2.31.0" {
			t.Errorf("%s: picked %+v with only a commit clean", eco, p)
		}
		// The running version stays, whatever it is.
		if p := PickParity(eco, commitA, append([]Candidate{{Version: commitA}}, releases...)); p == "" {
			t.Errorf("%s: no parity for a running commit", eco)
		}
	}
	// A commit is a version there.
	if p := Pick("github-actions", commitA, []Candidate{{Version: commitA}}); p.Parity != commitA {
		t.Errorf("github-actions: %+v", p)
	}
}

func TestCommitHasNoOrder(t *testing.T) {
	for _, eco := range []string{"npm", "pypi", "maven", "rubygems", "packagist", "nuget", "cargo", "go", "hex", "pub", "github-actions", "debian", "unheard-of", ""} {
		for _, commit := range []string{commitA, commitB} {
			for _, vt := range []string{"GIT", "semver", "custom", ""} {
				if in, ok := Within(eco, vt, "2.33.0", "0", commit, ""); in || ok {
					t.Errorf("%s %q: 2.33.0 is below commit %s", eco, vt, commit)
				}
				if in, ok := Within(eco, vt, "2.33.0", "", "", commit); in || ok {
					t.Errorf("%s %q: 2.33.0 is at most commit %s", eco, vt, commit)
				}
			}
			if _, ok := Order(eco, commit, "2.33.0"); ok {
				t.Errorf("%s: commit %s has an order", eco, commit)
			}
			if c, ok := Compare(eco, "", commit, commit); c != 0 || !ok {
				t.Errorf("%s: a commit does not equal itself", eco)
			}
		}
	}
	if in, ok := Within("npm", "semver", "2.33.0", "0", "3.0.0", ""); !in || !ok {
		t.Error("an ordinary range no longer matches")
	}
}

// The same cases as safe_harbour_is_release in aws-postgres.
func TestIsRelease(t *testing.T) {
	const commit = "c45d7c49ea75133e52ab22a8e9e13173938e36ff"
	for eco, cases := range map[string]map[string]bool{
		"pypi":           {"1.0": true, "2.0.0rc1": true, "0.8.4p2": true, "v1.2": true, "submission": false, "weblate-2.9": false, "pre-release": false, "all": false, commit: false},
		"npm":            {"1.2.3": true, "20261224": true, "all": false, "latest": false},
		"nuget":          {"3.3.101.21": true, "0.0.9.3-alpha": true, "all": false},
		"go":             {"v1.2.3": true, "v0.0.0-20210101000000-abcdefabcdef": true, "master": false},
		"github-actions": {"main": true, commit: true, "v4": true},
	} {
		for v, want := range cases {
			if got := IsRelease(eco, v); got != want {
				t.Errorf("%s %s: %v, want %v", eco, v, got, want)
			}
		}
	}
}

func TestCanPick(t *testing.T) {
	const commit = "02339dfda3a8f0a3b3bd4d8c4d2a4b0c1d2ec520"
	for eco, cases := range map[string]map[string]bool{
		"pypi":           {"1.0": true, "2.0.0rc1": true, "v1.2": true, commit: false, commit + ".": false, "2023-01-25": false, "0.3.9x": false, "v0.3.9x": false, "0.8.6p1": false},
		"npm":            {"1.2.3": true, "latest": false},
		"nuget":          {"3.3.101.21": true, "0.0.9.3-alpha": true},
		"go":             {"v1.2.3": true, "v0.0.0-20210101000000-abcdefabcdef": true, "1.22.4": true, "1.23rc1": false, "master": false, commit: false},
		"packagist":      {"v2.7.13": true, "submission": false},
		"rubygems":       {"1.0.0.pre1": true},
		"maven":          {"1.0-SNAPSHOT": true, "32.1.3-jre": true},
		"github-actions": {"main": true, commit: true, "v4": true},
		"docker":         {"17.06.0-ce": true, "alpine": true},
	} {
		for v, want := range cases {
			if got := CanPick(eco, v); got != want {
				t.Errorf("%s %s: %v, want %v", eco, v, got, want)
			}
		}
	}
}

// A version that no range can hold is never picked.
func TestAVersionWithoutAnOrderIsNeverPicked(t *testing.T) {
	day := int64(1700000000000)
	at := func(d int64) *int64 { ms := day + d*86400000; return &ms }
	p := Pick("pypi", "0.3.9", []Candidate{
		{Version: "0.3.9", PublishedAtMs: at(0), Exposed: true}, {Version: "0.3.10", PublishedAtMs: at(10)},
		{Version: "2023-01-25", PublishedAtMs: at(20)}, {Version: "02339dfda3a8f0a3b3bd4d8c4d2a4b0c1d2ec520.", PublishedAtMs: at(21)},
	})
	if p.Latest != "0.3.10" || p.Safest != "0.3.10" || p.Stable != "0.3.10" || len(p.Rolling) != 1 || p.Rolling[0] != "0.3.10" {
		t.Errorf("%+v", p)
	}
}

// The advisories and the inventory name the versions of stdlib and toolchain without the "v".
func TestGoVersionsWithoutAVArePicked(t *testing.T) {
	c := []Candidate{{Version: "1.22.3", Exposed: true}, {Version: "1.22.9"}, {Version: "1.22.10"}, {Version: "1.21.1", Exposed: true}}
	for i := range c {
		ms := int64(1700000000000) + int64(i)*86400000
		c[i].PublishedAtMs = &ms
	}
	p := Pick("go", "1.22.3", c)
	if p.Latest != "1.22.10" || p.Safest != "1.22.10" || p.Stable != "1.22.9" {
		t.Errorf("%+v", p)
	}
}
