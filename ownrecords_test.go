package match

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// The read that leaves out the records which cannot hold the installed version gives the same answer
// as reading them all: over records of every form of version, bound, status and alias.
func TestOwnRecordsAnswerAsTheWholeRead(t *testing.T) {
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
	if _, err := conn.Exec(ctx, limitTables); err != nil {
		t.Fatal(err)
	}

	versions := []string{"", "0", "0.0.0", "*", "-", "n/a", "1", "1.0", "1.2", "1.2.0", "1.2.0.0", "v1.2", "1.2.3", "1.2.3-1", "1.2.3-r0", "1.2.3-r4", "1.2.3-10.amzn2023",
		"1.2.3-1+deb12u1", "1.2.3~rc1", "1.2.3_p1", "1.2.3a", "1.2.*", "1.2.x", "1.2.3+", "1.2-1.4", "1.3", "1.10", "1.10.0-1", "2", "2.0.0", "02.0", "2.0-3", "10.4",
		"1:1.2.3-1", "0:1.2.3-1", "0:1.3-1", "2:0.9", "20240101", "<1.2.3", "< 2.0", ">=1.0, <1.2.3", ">= 1.2", "= 1.2.3", "1.1, 1.2.3, 2.0", "2.2.3,1.1.7", "1.2 and later",
		"unspecified", "9fceb02d0ae598e95dc970b74767f19372d61af8", "1234567", "1.2.3 ", "1.2.3.4.5", "1.2.3-1ubuntu2", "1.2.3^git1"}
	ordinary := []string{"0", "0.5-1", "0.9.1", "1.0", "1.1.9-2", "1.2", "1.2.3-1", "1.2.3-1+deb12u1", "1.2.3-r4", "1.2.4", "1.3", "1.10.0-1", "2.0.0", "2.0-3", "10.4", "20240101"}
	ends := append([]string{"", "", "", "", "", ""}, versions...)
	statuses := []string{"affected", "affected", "affected", "affected", "affected", "Affected ", "unaffected", "unknown", "git"}
	changes := []string{"", "", "", "", "", "", "", `[{"at":"1.2.4","status":"unaffected"}]`, `[{"at":"1.2.2","status":"affected"}]`, "junk"}
	types := []string{"", "deb", "semver", "rpm", "custom", "git", "apk"}
	vendors := map[string][]string{
		"debian": {"Debian:12", "Debian", "Debian Security Tracker", "Debian:13"},
		"wolfi":  {"Wolfi", "Chainguard"},
		"amazon": {"amazon:2023", "Amazon", "amazon:2"},
		"alpine": {"Alpine:v3.18", "Alpine"},
	}
	rnd := rand.New(rand.NewSource(1))
	pick := func(from []string) string { return from[rnd.Intn(len(from))] }
	var meta, affected, rows, aliases [][]any
	const ids = 300 // 1,000 gave the same, in two minutes
	id := func(eco string, n int) string {
		return []string{"CVE-2024-", "GHSA-", "DEBIAN-CVE-2024-"}[n%3] + eco + fmt.Sprint(n)
	}
	for _, eco := range []string{"debian", "wolfi", "amazon", "alpine"} {
		for n := range ids {
			state := "PUBLISHED"
			if rnd.Intn(25) == 0 {
				state = "REJECTED"
			}
			meta = append(meta, []any{id(eco, n), "osv", state, int64(n)})
			plain := rnd.Intn(3) > 0
			for p := range 1 + rnd.Intn(2) {
				uuid := fmt.Sprintf("%s-%d-%d", eco, n, p)
				affected = append(affected, []any{uuid, id(eco, n), "osv", pick(vendors[eco]), "acme"})
				for range rnd.Intn(3) + rnd.Intn(2) {
					lt, lte := pick(ends), ""
					if rnd.Intn(3) == 0 {
						lt, lte = "", lt
					} else if rnd.Intn(20) == 0 {
						lte = pick(ends)
					}
					var valid any
					if k := rnd.Intn(12); k < 2 {
						valid = k == 0
					}
					if plain {
						row := []any{uuid, "affected", "deb", pick(ordinary), "", "", nil, ""}
						if rnd.Intn(3) > 0 {
							row[4+rnd.Intn(2)] = pick(ordinary)
						}
						rows = append(rows, row)
						continue
					}
					status := pick(statuses)
					typ := pick(types)
					if status == "git" {
						status, typ = "affected", "git"
					}
					rows = append(rows, []any{uuid, status, typ, pick(versions), lt, lte, valid, pick(changes)})
				}
			}
			if rnd.Intn(4) == 0 {
				aliases = append(aliases, []any{id(eco, n), id(eco, rnd.Intn(ids))})
			}
		}
	}
	for table, c := range map[string]struct {
		columns []string
		rows    [][]any
	}{
		"CVEMetadata":        {[]string{"cveId", "source", "state", "datePublished"}, meta},
		"CVEAffected":        {[]string{"uuid", "cveId", "source", "vendor", "packageName"}, affected},
		"CVEAffectedVersion": {[]string{"affectedId", "status", "versionType", "version", "lessThan", "lessThanOrEqual", "isValidVersion", "changes"}, rows},
		"CVEAlias":           {[]string{"primaryCveId", "aliasCveId"}, aliases},
	} {
		if _, err := conn.CopyFrom(ctx, pgx.Identifier{table}, c.columns, pgx.CopyFromRows(c.rows)); err != nil {
			t.Fatal(table, err)
		}
	}

	if _, err := conn.Exec(ctx, `
		CREATE TEMP TABLE "CritRecord" ("cveId" text);
		CREATE INDEX ON pg_temp."CVEMetadata" ("cveId"); CREATE INDEX ON pg_temp."CVEAffected" ("cveId"); CREATE INDEX ON pg_temp."CVEAffected" (uuid);
		CREATE INDEX ON pg_temp."CVEAffectedVersion" ("affectedId"); CREATE INDEX ON pg_temp."CVEAlias" ("primaryCveId");
		ANALYZE pg_temp."CVEMetadata"; ANALYZE pg_temp."CVEAffected"; ANALYZE pg_temp."CVEAffectedVersion"; ANALYZE pg_temp."CVEAlias"`); err != nil {
		t.Fatal(err)
	}

	// The release's own rows, looked for in each vulnerability: releaseClause reads them once.
	for _, release := range []string{"debian:12", "amazon:2023", "alpine:v3.18"} {
		var differ, kept, dropped int
		if err := conn.QueryRow(ctx, `SELECT count(*) FILTER (WHERE once <> each), count(*) FILTER (WHERE each), count(*) FILTER (WHERE NOT each) FROM (
			SELECT `+releaseClause("a", 2)+` AS once, LOWER(a.vendor) = $2 OR LOWER(a.vendor) LIKE $2 || ':%' OR POSITION(':' IN a.vendor) = 0 AND NOT EXISTS (
				SELECT 1 FROM "CVEAffected" rr WHERE rr."cveId" IN (a."cveId", UPPER(split_part($2, ':', 1)) || '-' || a."cveId")
				AND (LOWER(rr.vendor) = $2 OR LOWER(rr.vendor) LIKE $2 || ':%') AND LOWER(rr."packageName") = LOWER($1)) AS each
			FROM "CVEAffected" a) x`, "acme", release).Scan(&differ, &kept, &dropped); err != nil || differ > 0 || kept == 0 || dropped == 0 {
			t.Errorf("%s: %d rows differ, %d kept, %d dropped, %v", release, differ, kept, dropped, err)
		}
	}

	limit, own := versionRangeCVELimit, readsWhole
	defer func() { versionRangeCVELimit, readsWhole = limit, own }()
	versionRangeCVELimit = 1 << 30
	db := &orderedRows{Querier: conn}
	left := 0
	for _, eco := range [][2]string{{"debian", "debian:12"}, {"wolfi", ""}, {"amazon", "amazon:2023"}, {"alpine", "alpine:v3.18"}} {
		for _, installed := range []string{"1.2.3-1", "1.2.3", "1.2", "1.2.0", "1.2.3-r3", "1.2.3-10.amzn2023", "1:1.2.3-1", "0:1.2.3-1", "1.2.3~rc1", "1.10", "2.0", "2", "0.9", "0", "1.2.3a", "1.2.3-1+deb12u1", "30000000", "v1.2.3", " 1.2.3", "junk", "1.2.3^git1"} {
			dep := Dependency{Name: "acme", Version: installed, Ecosystem: eco[0], Release: eco[1], Key: "acme"}
			answers := map[bool]map[string]Match{}
			for _, whole := range []bool{true, false} {
				readsWhole = func(Dependency) bool { return !whole }
				found, err := MatchDependency(ctx, db, dep)
				if err != nil {
					t.Fatal(eco, installed, err)
				}
				answers[whole] = map[string]Match{}
				for _, m := range found {
					answers[whole][m.CveID] = m
				}
			}
			for _, a := range affected {
				if strings.Contains(a[0].(string), eco[0]) {
					left++
				}
			}
			left -= db.read
			bad := 0
			for k := range union(answers[true], answers[false]) {
				if a, b := answers[true][k], answers[false][k]; !reflect.DeepEqual(a, b) {
					if bad++; bad < 4 {
						t.Errorf("%s %q %s\nwhole %+v\nown   %+v\n%s", eco[0], installed, k, a, b, rowsOf(rows, affected, k))
					}
				}
			}
			if len(answers[true]) == 0 || bad > 0 {
				t.Errorf("%s %q: %d of %d answers differ", eco[0], installed, bad, len(answers[true]))
			}
		}
	}
	t.Logf("%d records were left out", left)
	if left < 5000 {
		t.Errorf("only %d records were left out", left)
	}
}

// orderedRows gives the rows of a record a fixed order: the database chooses it, and with two ranges
// that hold a version it decides which of them is shown. It also counts the records that are read.
type orderedRows struct {
	Querier
	read int
}

func (o *orderedRows) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, "a.uuid = ANY($1::text[])") {
		o.read = len(args[0].([]string))
	}
	return o.Querier.Query(ctx, strings.ReplaceAll(sql, `ORDER BY a."cveId", a.uuid`, `ORDER BY a."cveId", a.uuid, v.version, v."lessThan", v."lessThanOrEqual", v.status, v."versionType", v.changes`), args...)
}

func union(a, b map[string]Match) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

func rowsOf(rows, affected [][]any, id string) string {
	out := ""
	for _, a := range affected {
		if a[1] == id {
			for _, r := range rows {
				if r[0] == a[0] {
					out += fmt.Sprintf("  %v %q\n", a[3], r)
				}
			}
		}
	}
	return out
}
