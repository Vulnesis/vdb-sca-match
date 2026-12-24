package suppression

import "testing"

// Runs with the other DB tests (SUPPRESSION_TEST_DATABASE_URL).

// Two statements of one document disagree about a package. The one that keeps
// the finding open must win whatever the order, unless it is older.
func TestDBIngestContestedStatement(t *testing.T) {
	const a = `{"@id":"pkg:npm/a@1.0.0"}`
	const a2 = `{"@id":"pkg:npm/a@2.0.0"}`
	const b = `{"@id":"pkg:npm/b@1.0.0"}`
	const rule, evidence = "component_not_present", "vulnerable_code_not_present"
	const older, newer = "2026-09-01T00:00:00Z", "2026-11-01T00:00:00Z"
	notAffected := func(justification, products, ts string) string {
		return vexStatement("no", "not_affected", justification, products, ts)
	}
	looking := func(products, ts string) string { return vexStatement("ui", "under_investigation", "", products, ts) }
	cases := []struct {
		name       string
		statements []string
		stateA     string
		stateB     string
		contested  int
	}{
		{"rule then under investigation", []string{notAffected(rule, a, ""), looking(a, "")}, "", "", 1},
		{"under investigation then rule", []string{looking(a, ""), notAffected(rule, a, "")}, "", "", 1},
		{"evidence then under investigation", []string{notAffected(evidence, a, ""), looking(a, "")}, "", "", 1},
		{"under investigation then evidence", []string{looking(a, ""), notAffected(evidence, a, "")}, "", "", 1},
		{"affected then evidence", []string{vexStatement("af", "affected", "", a, ""), notAffected(evidence, a, "")}, "exploitable", "", 1},
		{"another version", []string{looking(a, ""), notAffected(evidence, a2, "")}, "", "", 1},
		{"another package", []string{looking(a, ""), notAffected(evidence, b, "")}, "", "not_affected", 0},
		{"one of two packages, rule", []string{looking(a, ""), notAffected(rule, a+`,`+b, "")}, "", "suppressed", 1},
		{"one of two packages, evidence", []string{looking(a, ""), notAffected(evidence, a+`,`+b, "")}, "", "not_affected", 1},
		{"a newer not_affected stands", []string{looking(a, older), notAffected(evidence, a, newer)}, "not_affected", "", 0},
		{"an older not_affected gives way", []string{notAffected(evidence, a, older), looking(a, newer)}, "", "", 1},
		{"every package against one", []string{looking(a, ""), notAffected(rule, ``, "")}, "", "", 1},
		{"every package against one nobody can identify", []string{looking(`{"@id":"urn:x"}`, ""), notAffected(rule, ``, "")}, "", "", 1},
		{"one package against every", []string{looking(``, ""), notAffected(evidence, a, "")}, "not_affected", "", 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pool := setupDB(t)
			seedProductFindings(t, pool)
			e := &Engine{Putter: &fakePutter{}, Bucket: "b", Service: "test", Now: func() int64 { return 2000 }}
			res := ingestVEX(t, e, pool, vexDocument(c.statements...))
			if res.Contested != c.contested {
				t.Errorf("contested = %d, want %d", res.Contested, c.contested)
			}
			if got := latestTriage(t, pool, "f-a"); got != c.stateA {
				t.Errorf("a = %q, want %q", got, c.stateA)
			}
			if got := latestTriage(t, pool, "f-b"); got != c.stateB {
				t.Errorf("b = %q, want %q", got, c.stateB)
			}
		})
	}
}

// A won't fix is an affected statement too. It is a decision, so it does not
// contest a not_affected statement for another package or its own.
func TestDBWontFixContestsNothing(t *testing.T) {
	pool := setupDB(t)
	seedProductFindings(t, pool)
	e := &Engine{Putter: &fakePutter{}, Bucket: "b", Service: "test", Now: func() int64 { return 2000 }}
	wontFix := `{"@id":"wf","vulnerability":{"name":"CVE-2026-1"},"status":"affected","action_statement":"Will not fix: EOL","products":[{"@id":"pkg:npm/a@1.0.0"}]}`
	res := ingestVEX(t, e, pool, vexDocument(wontFix, vexStatement("no", "not_affected", "vulnerable_code_not_present", `{"@id":"pkg:npm/a@1.0.0"}`, "")))
	if res.Contested != 0 {
		t.Errorf("contested = %d, want 0", res.Contested)
	}
}
