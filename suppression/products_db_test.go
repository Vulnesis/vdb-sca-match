package suppression

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Runs with the other DB tests (SUPPRESSION_TEST_DATABASE_URL).

// seedProductFindings adds one vulnerability in two packages.
func seedProductFindings(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	mustExec(t, pool, `
		INSERT INTO "Finding" (uuid, "findingId", "orgId", "repoName", source, category, "createdAt", "modifiedAt", "detectionTitle", purl, aliases, "packageName", "packageVersion", "scannerRunUuid") VALUES
		  ('f-a', 'CVE-2026-1', 'org-1', 'acme/app', 'cli', 'sca', 1900, 1900, 't', 'pkg:npm/a@1.0.0', NULL, 'a', '1.0.0', 'run-old'),
		  ('f-b', 'CVE-2026-1', 'org-1', 'acme/app', 'cli', 'sca', 1900, 1900, 't', 'pkg:npm/b@1.0.0', NULL, 'b', '1.0.0', 'run-old'),
		  ('f-none', 'CVE-2026-1', 'org-1', 'acme/app', 'cli', 'sca', 1900, 1900, 't', NULL, NULL, 'c', '1.0.0', 'run-old');
	`)
}

// vexStatement is one OpenVEX statement about CVE-2026-1. ts may be empty.
func vexStatement(ref, status, justification, products, ts string) string {
	s := fmt.Sprintf(`{"@id":%q,"vulnerability":{"name":"CVE-2026-1"},"status":%q,"products":[%s]`, ref, status, products)
	if justification != "" {
		s += fmt.Sprintf(`,"justification":%q`, justification)
	}
	if ts != "" {
		s += fmt.Sprintf(`,"timestamp":%q`, ts)
	}
	return s + `}`
}

func vexDocument(statements ...string) []byte {
	out := `{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme/vex/p","author":"Acme","timestamp":"2026-10-01T00:00:00Z","statements":[`
	for i, s := range statements {
		if i > 0 {
			out += ","
		}
		out += s
	}
	return []byte(out + `]}`)
}

func ingestVEX(t *testing.T, e *Engine, pool *pgxpool.Pool, data []byte) IngestResult {
	t.Helper()
	res, err := e.Ingest(context.Background(), pool, IngestInput{OrgID: org, Data: data, Origin: "upload", Actor: cliActor})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// A product named without a purl must hide nothing, neither through a rule nor
// through a not_affected written to Triage, and the caller must hear about it.
func TestDBIngestProductWithoutPurl(t *testing.T) {
	const hashOnly = `{"hashes":{"sha-256":"ab"}}`
	const urn = `{"@id":"urn:sha256:ab"}`
	const a = `{"@id":"pkg:npm/a@1.0.0"}`
	const rule, evidence = "component_not_present", "vulnerable_code_not_present"
	cases := []struct {
		name          string
		justification string
		products      string
		rules         int
		states        [3]string // f-a, f-b, f-none
		unmatched     []string
	}{
		{"rule, urn", rule, urn, 0, [3]string{}, []string{"urn:sha256:ab"}},
		{"rule, hashes only", rule, hashOnly, 0, [3]string{}, []string{"sha-256:ab"}},
		{"rule, some with a purl", rule, urn + `,` + a + `,` + hashOnly, 1, [3]string{"suppressed"}, []string{"urn:sha256:ab", "sha-256:ab"}},
		{"rule, no products", rule, ``, 1, [3]string{"suppressed", "suppressed", "suppressed"}, nil},
		{"evidence, urn", evidence, urn, 0, [3]string{}, []string{"urn:sha256:ab"}},
		{"evidence, some with a purl", evidence, urn + `,` + a, 0, [3]string{"not_affected"}, []string{"urn:sha256:ab"}},
		{"evidence, subcomponent without a purl", evidence, `{"@id":"pkg:npm/a@1.0.0","subcomponents":[{"@id":"urn:z"}]}`, 0, [3]string{}, []string{"urn:z"}},
		{"evidence, no products", evidence, ``, 0, [3]string{"not_affected", "not_affected", "not_affected"}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pool := setupDB(t)
			seedProductFindings(t, pool)
			e := &Engine{Putter: &fakePutter{}, Bucket: "b", Service: "test", Now: func() int64 { return 2000 }}
			res := ingestVEX(t, e, pool, vexDocument(vexStatement("s1", "not_affected", c.justification, c.products, "")))
			if len(res.Created) != c.rules {
				t.Errorf("created %d rules, want %d", len(res.Created), c.rules)
			}
			if res.UnmatchedProducts != len(c.unmatched) || !slices.Equal(res.UnmatchedNames, c.unmatched) {
				t.Errorf("unmatched = %d %q, want %q", res.UnmatchedProducts, res.UnmatchedNames, c.unmatched)
			}
			for i, f := range []string{"f-a", "f-b", "f-none"} {
				if got := latestTriage(t, pool, f); got != c.states[i] {
					t.Errorf("%s triage = %q, want %q", f, got, c.states[i])
				}
			}
			if n := scalar[int](t, pool, `SELECT count(*) FROM "OpenVexStatement"`); n != 1 {
				t.Errorf("the statement itself must still be stored, got %d rows", n)
			}
		})
	}
}

// A newer statement about a product nobody can identify must not withdraw a
// rule that covers the whole vulnerability.
func TestDBUnmatchedStatementSupersedesNothing(t *testing.T) {
	pool := setupDB(t)
	seedProductFindings(t, pool)
	e := &Engine{Putter: &fakePutter{}, Bucket: "b", Service: "test", Now: func() int64 { return 2000 }}
	first := ingestVEX(t, e, pool, vexDocument(vexStatement("s1", "not_affected", "component_not_present", ``, "")))
	if len(first.Created) != 1 {
		t.Fatalf("first = %+v", first)
	}
	next := ingestVEX(t, e, pool, vexDocument(vexStatement("s2", "under_investigation", "", `{"@id":"urn:x"}`, "2026-11-01T00:00:00Z")))
	if len(next.Superseded) != 0 || next.UnmatchedProducts != 1 {
		t.Errorf("next = %+v, want nothing superseded and one unmatched product", next)
	}
}

func TestDBUnmatchedNamesAreCappedAndCountedOnce(t *testing.T) {
	pool := setupDB(t)
	e := &Engine{Putter: &fakePutter{}, Bucket: "b", Service: "test", Now: func() int64 { return 2000 }}
	products := ""
	for i := range maxUnmatchedNames + 5 {
		if i > 0 {
			products += ","
		}
		products += fmt.Sprintf(`{"@id":"urn:x:%d"}`, i)
	}
	res := ingestVEX(t, e, pool, vexDocument(
		vexStatement("s1", "not_affected", "component_not_present", products, ""),
		vexStatement("s2", "fixed", "", products, "")))
	if res.UnmatchedProducts != maxUnmatchedNames+5 || len(res.UnmatchedNames) != maxUnmatchedNames {
		t.Errorf("unmatched = %d with %d names", res.UnmatchedProducts, len(res.UnmatchedNames))
	}
}
