package suppression

import (
	"context"
	"testing"

	"github.com/Vulnetix/vdb-cyclonedx/vexrules"
)

// A rule stored under an old spelling of its package is the same rule: it is
// superseded by a newer statement in another spelling, holds back an older one,
// and covers the package's findings however their purl is written.
func TestDBRulesAreKeyedByPackageNotBySpelling(t *testing.T) {
	needOnePurlSpelling(t)
	pool := setupDB(t)
	ctx := context.Background()
	e := &Engine{Putter: &fakePutter{}, Bucket: "b", Service: "test", Now: func() int64 { return 2000 }}
	mustExec(t, pool, `
		INSERT INTO "Finding" (uuid, "findingId", "orgId", "repoName", source, category, "createdAt", "modifiedAt", "detectionTitle", purl, "packageName", "packageVersion") VALUES
		  ('f-own', 'CVE-2030-1', 'org-1', 'acme/app', 'cli', 'sca', 1900, 1900, 't', 'pkg:golang/github.com%2Facme%2Flib@v1.0.0', 'github.com/acme/lib', 'v1.0.0'),
		  ('f-longer', 'CVE-2030-1', 'org-1', 'acme/app', 'cli', 'sca', 1900, 1900, 't', 'pkg:golang/github.com%2Facme%2Flibrary@v1.0.0', 'github.com/acme/library', 'v1.0.0');
		INSERT INTO "Suppression" (uuid, "orgId", "suppressionType", reason, "createdAt", "repositoryFullName", origin, "isActive", "vulnerabilityId", "productPurlBase", "sourceKind", "matchBasis", "statementTimestamp") VALUES
		  ('s-old', 'org-1', 'false_positive', 'r', 1, 'acme/app', 'vex', true, 'CVE-2030-1', 'pkg:golang/github.com%2Facme%2Flib', 'vex', 'structured', 1000),
		  ('s-longer', 'org-1', 'false_positive', 'r', 1, 'acme/app', 'vex', true, 'CVE-2030-1', 'pkg:golang/github.com%2Facme%2Flibrary', 'vex', 'structured', 1000),
		  ('s-marker', 'org-1', 'false_positive', 'r', 1, 'acme/app', 'vex', true, 'CVE-2030-1', 'pkg:golang/github.com/acme/lib', 'vex', 'marker', 1000),
		  ('s-none', 'org-1', 'false_positive', 'r', 1, 'acme/app', 'vex', true, 'CVE-2030-1', NULL, 'vex', 'structured', 1000);
	`)
	active := func(id string) bool {
		return scalar[bool](t, pool, `SELECT "isActive" FROM "Suppression" WHERE uuid = $1`, id)
	}
	doc := func(ts string) []byte {
		return []byte(`{"@context":"https://openvex.dev/ns/v0.2.0","@id":"https://acme/vex/` + ts + `","author":"Acme","timestamp":"` + ts + `",
			"statements":[{"@id":"s1","vulnerability":{"name":"CVE-2030-1"},"products":[{"@id":"pkg:golang/github.com/acme/lib@v1.0.0"}],
			"status":"not_affected","justification":"vulnerable_code_not_in_execute_path"}]}`)
	}
	in := IngestInput{OrgID: org, Origin: "upload", Repository: "acme/app", Actor: cliActor}

	in.Data = doc("1970-01-01T00:10:00Z") // 600, before the stored rules
	if res, err := e.Ingest(ctx, pool, in); err != nil || len(res.Superseded) != 0 {
		t.Fatalf("an older statement: %+v %v", res, err)
	}
	if !active("s-old") {
		t.Fatal("an older statement ended the rule")
	}

	in.Data = doc("2026-11-01T00:00:00Z")
	res, err := e.Ingest(ctx, pool, in)
	if err != nil || len(res.Superseded) != 1 || res.Superseded[0] != "s-old" {
		t.Fatalf("superseded %v, want only s-old (%v)", res.Superseded, err)
	}
	if !active("s-longer") || !active("s-marker") || !active("s-none") {
		t.Error("a rule for another package, a marker, or one without a product was superseded")
	}
}

func TestDBOldSpellingRuleCoversFindings(t *testing.T) {
	needOnePurlSpelling(t)
	pool := setupDB(t)
	e := &Engine{Putter: &fakePutter{}, Bucket: "b", Service: "test", Now: func() int64 { return 2000 }}
	mustExec(t, pool, `
		INSERT INTO "Suppression" (uuid, "orgId", "suppressionType", reason, "createdAt", origin, "isActive", "vulnerabilityId", "productPurlBase", "sourceKind", "matchBasis") VALUES
		  ('s-npm', 'org-1', 'false_positive', 'r', 1, 'vex', true, 'CVE-2030-2', 'pkg:npm/@acme/a', 'vex', 'structured');
		INSERT INTO "Finding" (uuid, "findingId", "orgId", "repoName", source, category, "createdAt", "modifiedAt", "detectionTitle", purl, "packageName", "packageVersion") VALUES
		  ('f1', 'CVE-2030-2', 'org-1', 'acme/app', 'cli', 'sca', 1900, 1900, 't', 'pkg:npm/%40acme%2Fa@1', '@acme/a', '1'),
		  ('f2', 'CVE-2030-2', 'org-1', 'acme/app', 'cli', 'sca', 1900, 1900, 't', 'pkg:npm/acme/a@1', '@acme/a', '1'),
		  ('f3', 'CVE-2030-2', 'org-1', 'acme/app', 'cli', 'sca', 1900, 1900, 't', 'pkg:npm/%40other%2Fa@1', '@other/a', '1'),
		  ('f4', 'CVE-2030-2', 'org-1', 'acme/app', 'cli', 'sca', 1900, 1900, 't', 'pkg:npm/%40acme%2Fab@1', '@acme/ab', '1');
	`)
	if _, err := e.Apply(context.Background(), pool, Scope{OrgID: org, FindingUuids: []string{"f1", "f2", "f3", "f4"}}); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"f1": "suppressed", "f2": "suppressed", "f3": "", "f4": ""} {
		if got := latestTriage(t, pool, id); got != want {
			t.Errorf("%s is %q, want %q", id, got, want)
		}
	}
}

// needOnePurlSpelling skips a test that needs a vdb-cyclonedx newer than go.mod
// requires. The services build against its main branch and have it.
func needOnePurlSpelling(t *testing.T) {
	t.Helper()
	if vexrules.PurlBase("pkg:npm/@a/b") != "pkg:npm/%40a/b" {
		t.Skip("this vdb-cyclonedx keeps purl spellings apart")
	}
}
