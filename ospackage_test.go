package match

import (
	"context"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// osQuerier answers MatchOSPackage's three reads: the distribution's rows, the
// upstream rows, and the question which upstream CVEs the distribution answers.
type osQuerier struct {
	distro, upstream [][]any
	notices          []string // update notices that name a CVE
	mentioned        []string
	skipped          []string
}

func (q *osQuerier) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	native, _, _ := nativeOnlyClauses() // only the upstream read has it
	switch {
	case strings.Contains(sql, "WITH hop"):
		q.skipped = args[len(args)-1].([]string)
		var rows [][]any
		for _, id := range q.mentioned {
			if !slices.Contains(q.skipped, id) {
				rows = append(rows, []any{id})
			}
		}
		return &fakeRows{rows: rows}, nil
	case strings.Contains(sql, "UNION SELECT \"aliasCveId\" FROM"):
		var rows [][]any
		for _, id := range q.notices {
			rows = append(rows, []any{id})
		}
		return &fakeRows{rows: rows}, nil
	case strings.Contains(sql, "CVEAffectedVersion") && strings.Contains(sql, native):
		return &fakeRows{rows: q.upstream}, nil
	case strings.Contains(sql, "CVEAffectedVersion"):
		return &fakeRows{rows: q.distro}, nil
	}
	return &fakeRows{}, nil
}

func (q *osQuerier) QueryRow(context.Context, string, ...any) pgx.Row { return errRow{} }

func osRow(id, vendor, fixed string) []any {
	return []any{id, id + vendor, "osv", "affected", "rpm", "0", fixed, nil, nil, nil, vendor}
}

func TestMatchOSPackageReadsAReleaseAsOneStream(t *testing.T) {
	for _, c := range []struct {
		name, purl, version, vendor, fixed string
		want                               bool
	}{
		{"same release, next upstream branch", "pkg:rpm/almalinux/openssl@3.0.7-6.el9_2?distro=almalinux-9.2&epoch=1", "3.0.7-6.el9_2", "AlmaLinux:9", "1:3.5.5-1.el9_7", true},
		{"same release, already fixed", "pkg:rpm/almalinux/openssl@3.5.5-1.el9_7?distro=almalinux-9.7&epoch=1", "3.5.5-1.el9_7", "AlmaLinux:9", "1:3.5.5-1.el9_7", false},
		{"row that names it in the build only", "pkg:rpm/almalinux/openssl@3.0.7-6.el9_2?distro=almalinux-9.2&epoch=1", "3.0.7-6.el9_2", "AlmaLinux", "1:3.5.5-1.el9_7", true},
		{"package that names it in the build only", "pkg:rpm/almalinux/openssl@3.0.7-6.el9_2?epoch=1", "3.0.7-6.el9_2", "AlmaLinux:9", "1:3.5.5-1.el9_7", true},
		{"row without a release", "pkg:rpm/almalinux/openssl@3.0.7-6.el9_2?distro=almalinux-9.2&epoch=1", "3.0.7-6.el9_2", "AlmaLinux", "1:3.5.5-1", false},
		{"package without a release", "pkg:rpm/almalinux/openssl@3.0.7-6?epoch=1", "3.0.7-6", "AlmaLinux:9", "1:3.5.5-1.el9_7", false},
		{"module streams stay apart", "pkg:rpm/rocky/nodejs@20.11.1-1.module%2Bel9?distro=rocky-9.4&epoch=1", "20.11.1-1.module+el9", "Rocky Linux:9", "1:22.4.0-1.module+el9", false},
	} {
		q := &osQuerier{distro: [][]any{osRow("ALSA-1", c.vendor, c.fixed)}}
		dep := Dependency{Name: "openssl", Version: EpochVersion(c.purl, c.version), Release: DistroRelease(c.purl)}
		got, err := MatchOSPackage(context.Background(), q, dep, DistroEcosystem(c.purl), "")
		if err != nil {
			t.Fatal(err)
		}
		if (len(got) == 1) != c.want {
			t.Errorf("%s: got %v, want a match %v", c.name, got, c.want)
		}
	}
}

// An advisory left out as another branch's fix is named to the query, which then
// does not count it as the distribution's answer.
func TestMatchOSPackageNamesSkippedAdvisories(t *testing.T) {
	q := &osQuerier{
		distro:   [][]any{osRow("ALPINE-CVE-2024-1", "Alpine", "3.5.1-r0")},
		upstream: [][]any{osRow("CVE-2024-1", "openssl", "3.3.9"), osRow("CVE-2024-2", "openssl", "3.3.9")},
	}
	q.mentioned = []string{"CVE-2024-2"}
	got, err := MatchOSPackage(context.Background(), q, Dependency{Name: "openssl", Version: "3.3.1-r0"}, "alpine", "")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"ALPINE-CVE-2024-1"}; !reflect.DeepEqual(q.skipped, want) {
		t.Errorf("skipped = %v, want %v", q.skipped, want)
	}
	if len(got) != 1 || got[0].CveID != "CVE-2024-1" || !strings.Contains(got[0].Method, "upstream:distro-silent") {
		t.Errorf("got %+v, want CVE-2024-1 as an upstream result", got)
	}
}

func TestMatchOSPackageLeavesOutUpdateNotices(t *testing.T) {
	q := &osQuerier{notices: []string{"RHBA-2024:2"}}
	for _, id := range []string{"RLBA-2024:1", "ALEA-2024:1", "RHBA-2024:2", "RLSA-2024:3"} {
		q.distro = append(q.distro, osRow(id, "Rocky Linux:9", "2.0-1.el9"))
	}
	got, err := MatchOSPackage(context.Background(), q, Dependency{Name: "x", Version: "1.0-1.el9", Release: "rocky linux:9"}, "rocky", "")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, m := range got {
		ids[m.CveID] = true
	}
	if want := map[string]bool{"RHBA-2024:2": true, "RLSA-2024:3": true}; !reflect.DeepEqual(ids, want) {
		t.Errorf("got %v, want %v", ids, want)
	}
}

// An advisory can state a fix for several branches. The one on the installed
// branch decides, whichever comes first, and the advisory is the answer.
func TestMatchOSPackageUsesTheRangeOnTheInstalledBranch(t *testing.T) {
	const id = "CVE-2021-22925"
	for version, want := range map[string]string{
		"7.67.0-r4": "<7.67.0-r5", // affected
		"7.67.0-r5": "",           // fixed on its branch
		"7.70.0-r0": "upstream",   // no fix stated for its branch
	} {
		for _, fixes := range [][]string{{"7.67.0-r5", "7.78.0-r0"}, {"7.78.0-r0", "7.67.0-r5"}} {
			q := &osQuerier{mentioned: []string{id}, upstream: [][]any{osRow(id, "curl", "7.78.0")}}
			for _, f := range fixes {
				q.distro = append(q.distro, osRow(id, "Alpine", f))
			}
			got, err := MatchOSPackage(context.Background(), q, Dependency{Name: "curl", Version: version}, "alpine", "")
			if err != nil {
				t.Fatal(err)
			}
			have := ""
			for _, m := range got {
				if have = m.VulnerableRange; strings.Contains(m.Method, "upstream:distro-silent") {
					have = "upstream"
				}
			}
			if len(got) > 1 || have != want {
				t.Errorf("%s with fixes %v: got %+v, want %q", version, fixes, got, want)
			}
		}
	}
}
