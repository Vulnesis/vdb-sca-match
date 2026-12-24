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
