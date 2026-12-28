package match

import (
	"context"
	"strings"
	"testing"
)

func TestRPMRelease(t *testing.T) {
	for _, c := range []struct{ eco, release, version, want string }{
		{"rocky", "", "1.4.11-1.el9_8", "el9"},
		{"redhat", "", "0:1.3-8.module+el8.10.0+1616+fc96bc48", "el8"},
		{"fedora", "", "8.6.0-3.fc41", "fc41"},
		{"rocky", "rocky linux:9", "1.0-1.el8", "el9"}, // the purl names it, and the el8 build runs on 9
		{"redhat", "red hat:enterprise_linux:9", "1.0-1", "el9"},
		{"rocky", "", "5.1.8", ""},
		{"maven", "", "1.0.el7", ""},
		{"debian", "debian:12", "5.2-1", ""},
		{"amazon", "amazon:2023", "3.0.8-1.amzn2023", ""},
	} {
		if got := rpmRelease(c.eco, c.release, c.version); got != c.want {
			t.Errorf("rpmRelease(%s, %q, %q) = %q, want %q", c.eco, c.release, c.version, got, c.want)
		}
	}
}

// Rocky Linux 10 fixed 1.4.11-1.el10_2.1; that says nothing about the build of release 9. Two plain
// builds of one release are one stream, whatever their upstream versions. A module stream has its
// own fix, and so has a product built on the distribution.
func TestAnRPMFixCountsForItsOwnReleaseAndStream(t *testing.T) {
	const el9 = "pkg:rpm/rocky/p?distro=rocky-9.8"
	for _, c := range []struct {
		name, purl, installed string
		fixes                 []string
		want                  string // the range that matches, or ""
	}{
		{"another release", "", "1.4.11-1.el9_8", []string{"1.4.11-1.el10_2.1"}, ""},
		{"another release, by the purl", el9, "1.4.11-1", []string{"1.4.11-1.el10_2.1"}, ""},
		{"the same release, another minor", el9, "1.4.11-1.el9_6", []string{"1.4.11-1.el9_8"}, "1.4.11-1.el9_8"},
		{"its own fix among others", el9, "1.4.11-1.el9_8", []string{"1.4.11-1.el10_2.1", "1.4.11-2.el9_8"}, "1.4.11-2.el9_8"},
		{"fixed in its own release, not in another", el9, "1.4.11-2.el9_8", []string{"1.4.11-3.el10_2", "1.4.11-2.el9_8"}, ""},
		{"a bound without a release", "", "1.4.11-1.el9_8", []string{"1.4.11-1.el10_2.1", "1.4.12"}, "1.4.12"},
		{"a package without a release", "", "1.4.11-1", []string{"1.4.12-1.el10_2.1"}, "1.4.12-1.el10_2.1"},
		{"a newer upstream version in the release", "", "52.1-1.el9_8", []string{"53.0-1.el10_2", "79.0.0-1.el9_9.3"}, "79.0.0-1.el9_9.3"},
		{"another module stream", "", "18.20.8-1.module+el8.10.0+1+a", []string{"20.19.2-1.module+el8.10.0+2+b"}, ""},
		{"its own module stream", "", "18.20.8-1.module+el8.10.0+1+a", []string{"20.19.2-1.module+el8.10.0+2+b", "18.20.9-1.module+el8.10.0+3+c"}, "18.20.9-1.module+el8.10.0+3+c"},
		{"a product on the distribution", "", "10.2.5-4.el7", []string{"14.2.11-147.el7cp"}, ""},
	} {
		q := &fakeQuerier{}
		for i, f := range c.fixes {
			q.versionRange = append(q.versionRange, vrs("CVE-A", "p"+string(rune('0'+i)), "rocky_linux_advisory", "affected", "0", f))
		}
		got, err := MatchOSPackage(context.Background(), q, Dependency{Name: "p", Version: c.installed, Release: DistroRelease(c.purl)}, "rocky", "")
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case c.want == "" && len(got) != 0, c.want != "" && (len(got) != 1 || !strings.HasSuffix(got[0].VulnerableRange, c.want)):
			t.Errorf("%s: got %+v, want %q", c.name, got, c.want)
		}
	}
}

func TestOnlyTheOwnReleaseSpeaksForAnUpstreamMatch(t *testing.T) {
	for version, want := range map[string]bool{"1.4.11-1.el9_8": true, "1.4.11-1": false} {
		q := &fakeQuerier{versionRange: [][]any{vrs("CVE-A", "p", "cve.org", "affected", "0", "1.5.0")}}
		if _, err := MatchOSPackage(context.Background(), q, Dependency{Name: "p", Version: version}, "rocky", ""); err != nil {
			t.Fatal(err)
		}
		if last := q.queries[len(q.queries)-1]; !strings.Contains(last, "WITH hop") || strings.Contains(last, `!~ $`) != want {
			t.Errorf("%s: the mentions must be limited to the own release: %v, in %s", version, want, last)
		}
	}
}
