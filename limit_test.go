package match

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
)

// limitTables hide the database's own, so any database will do.
const limitTables = `
	CREATE TEMP TABLE "CVEMetadata" ("cveId" text, source text, state text, "datePublished" bigint);
	CREATE TEMP TABLE "CVEAlias" ("primaryCveId" text, "aliasCveId" text);
	CREATE TEMP TABLE "CVEAffected" (uuid text, "cveId" text, source text, vendor text, "packageName" text, product text, "collectionURL" text);
	CREATE TEMP TABLE "CVEAffectedVersion" ("affectedId" text, status text, "versionType" text, version text, "lessThan" text, "lessThanOrEqual" text, "isValidVersion" boolean, changes text);`

// Four vulnerabilities of one package, and a limit of two, three and four.
func TestALookupSaysWhatItDidNotCheck(t *testing.T) {
	dsn := os.Getenv("SCA_MATCH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SCA_MATCH_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, limitTables+`
		INSERT INTO "CVEMetadata" SELECT 'CVE-2024-' || n, s, 'PUBLISHED', n FROM generate_series(1, 4) n, unnest('{osv,nvd}'::text[]) s;
		INSERT INTO "CVEMetadata" VALUES ('CVE-2024-9', 'osv', 'REJECTED', 9);
		INSERT INTO "CVEAffected" SELECT "cveId" || source || v, "cveId", source, v, 'linux' FROM "CVEMetadata", unnest('{Debian:12,Debian:13}'::text[]) v;
		INSERT INTO "CVEAffectedVersion" SELECT uuid, 'affected', 'deb', '0', '6.2' FROM "CVEAffected"`); err != nil {
		t.Fatal(err)
	}
	old := versionRangeCVELimit
	defer func() { versionRangeCVELimit = old }()
	for limit, unchecked := range map[int]int{2: 2, 3: 1, 4: 0, 5: 0} {
		versionRangeCVELimit = limit
		left := 0
		dep := Dependency{Name: "linux", Version: "6.1.176-1", Unchecked: &left}
		m, _, err := matchVersionRange(ctx, conn, dep)
		if err != nil {
			t.Fatal(err)
		}
		if left != unchecked || len(m) != 4-unchecked || m[len(m)-1].CveID != "CVE-2024-4" {
			t.Errorf("limit %d: %d not checked, want %d; %+v", limit, left, unchecked, m)
		}
		dep.Unchecked = nil // nobody asks
		if m, _, err := matchVersionRange(ctx, conn, dep); err != nil || len(m) != 4-unchecked {
			t.Errorf("limit %d, nobody asks: %v %+v", limit, err, m)
		}
	}
}

// A distribution has more records for a package than the limit. The oldest one affects the installed
// version. The upstream pass and a lookup without a release keep the limit and say so.
func TestADistributionsOwnRecordsAreReadWhole(t *testing.T) {
	dsn := os.Getenv("SCA_MATCH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SCA_MATCH_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, limitTables+`
		INSERT INTO "CVEMetadata" SELECT 'CVE-2024-' || 10000 + n, s, 'PUBLISHED', n FROM generate_series(1, 2005) n, unnest('{osv,nvd}'::text[]) s;
		INSERT INTO "CVEAffected" SELECT "cveId" || source, "cveId", source, CASE source WHEN 'osv' THEN 'Debian:12' ELSE 'Linux' END, 'linux' FROM "CVEMetadata";
		INSERT INTO "CVEAffectedVersion" SELECT uuid, 'affected', 'deb', '0', CASE "cveId" WHEN 'CVE-2024-10001' THEN '6.2' ELSE '6.1' END FROM "CVEAffected"`); err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{{"debian", "debian:12"}, {"debian", ""}, {"", "debian:12"}} {
		left := 0
		dep := Dependency{Name: "linux", Version: "6.1.176-1", Ecosystem: c[0], Release: c[1], Unchecked: &left}
		m, _, err := matchVersionRange(ctx, conn, dep)
		if err != nil {
			t.Fatal(err)
		}
		found, want, unchecked := "", "CVE-2024-10001", 0
		if c[0] == "" || c[1] == "" {
			want, unchecked = "", 5
		}
		for _, x := range m {
			if x.isSpecific {
				found += x.CveID
			}
		}
		if found != want || left != unchecked {
			t.Errorf("%q: %q affect it and %d not checked, want %q and %d", c, found, left, want, unchecked)
		}
	}
}

// The passes of one package share the counter: the highest stays.
func TestTheHighestNumberOfUncheckedStays(t *testing.T) {
	row := append(vr("CVE-1", "p", "affected", "1.0.0", "2.0.0"), "", "2005")
	left := 9
	for _, want := range []int{9, 5} {
		MatchDependencyMust(t, &fakeQuerier{versionRange: [][]any{row}}, Dependency{Name: "p", Version: "1.5.0", Ecosystem: "npm", Unchecked: &left})
		if left != want {
			t.Errorf("%d not checked, want %d", left, want)
		}
		left = 0
	}
}
