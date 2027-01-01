package suppression

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// The tables the archived repository rule reads beside the engine's own.
const archivedSchema = `
	DROP TABLE IF EXISTS "VdbOrganization", "GitHubAppInstallation", "ForgeConnection", "GitHubAppInstallationRepo", "GitHubRepository";
	CREATE TABLE "VdbOrganization" (uuid TEXT PRIMARY KEY, "tenantOrgId" TEXT, "saasOrgId" TEXT, "resolveArchivedRepos" BOOLEAN NOT NULL DEFAULT true);
	CREATE TABLE "GitHubAppInstallation" ("tenantUuid" TEXT, "installationId" BIGINT, status TEXT);
	CREATE TABLE "ForgeConnection" ("tenantOrgId" TEXT, "connectionKey" BIGINT, status TEXT, "deletedAt" BIGINT);
	CREATE TABLE "GitHubAppInstallationRepo" ("installationId" BIGINT, "repoId" BIGINT, "ownerLogin" TEXT, name TEXT, "fullNameLower" TEXT, host TEXT DEFAULT 'github.com', archived BOOLEAN DEFAULT false);
	CREATE TABLE "GitHubRepository" (id INT PRIMARY KEY, "hostUrl" TEXT, "fullName" TEXT, private BOOLEAN DEFAULT false, visibility TEXT DEFAULT 'public', archived BOOLEAN DEFAULT false);
	ALTER TABLE "ScannerRun" ADD COLUMN "githubRepositoryId" INT;
	ALTER TABLE "CliScanEnvironment" ADD COLUMN "gitRemotes" TEXT, ADD COLUMN "ciServerUrl" TEXT, ADD COLUMN "ciRepository" TEXT;
	ALTER TABLE "Finding" ADD COLUMN "repoSource" TEXT, ADD COLUMN cwes TEXT;
	ALTER TABLE "Triage" ADD COLUMN "seenAt" BIGINT, ADD COLUMN "cvssVector" TEXT, ADD COLUMN "cvssScore" TEXT, ADD COLUMN "cvssSource" TEXT,
		ADD COLUMN "cwssVector" TEXT, ADD COLUMN "cwssScore" TEXT, ADD COLUMN "epssPercentile" TEXT, ADD COLUMN "epssScore" TEXT,
		ADD COLUMN remediation TEXT, ADD COLUMN "cvssTemporalVector" TEXT, ADD COLUMN "cvssTemporalScore" TEXT, ADD COLUMN "disappearedAt" BIGINT;
	INSERT INTO "VdbOrganization" VALUES ('tenant-1', NULL, 'org-1'), ('tenant-2', NULL, 'org-2');
	INSERT INTO "GitHubAppInstallation" VALUES ('tenant-1', 7, 'active');
	INSERT INTO "GitHubAppInstallationRepo" VALUES (7, 1, 'Acme', 'Old', 'acme/old', 'github.com', true), (7, 2, 'acme', 'live', 'acme/live', 'github.com', false);
	INSERT INTO "ScannerRun" (uuid, "createdAt", "orgId", "repoName") VALUES ('r1', 1, 'org-1', 'acme/old'), ('r2', 1, 'org-1', 'acme/live');
	INSERT INTO "CliScanEnvironment" (uuid, "orgId", "scannerRunUuid", "createdAt", "gitCommit", "gitRemotes")
		VALUES ('e1', 'org-1', 'r1', 1, 'abc123', '["git@github.com:acme/old.git"]'), ('e2', 'org-1', 'r2', 1, 'def456', '["git@github.com:acme/live.git"]');`

type archiveFixture struct {
	*testing.T
	pool *pgxpool.Pool
	put  *fakePutter
	eng  *Engine
}

func newArchiveFixture(t *testing.T) *archiveFixture {
	pool := setupDB(t)
	mustExec(t, pool, archivedSchema)
	put := &fakePutter{}
	return &archiveFixture{t, pool, put, &Engine{Service: "test", Putter: put, Bucket: "b", Now: func() int64 { return 1_800_000_000 }}}
}

func (x *archiveFixture) finding(id, org, run, repo, category, state, more string) {
	x.Helper()
	mustExec(x.T, x.pool, `INSERT INTO "Finding" (uuid, "findingId", "orgId", "repoName", source, category, "createdAt", "modifiedAt", "detectionTitle", purl, "packageName", "packageVersion", "scannerRunUuid")
		VALUES ('`+id+`', 'CVE-2027-`+id+`', '`+org+`', NULLIF('`+repo+`', ''), 'cli', '`+category+`', 1, 1, 't', 'pkg:npm/`+id+`@1.0.0', '`+id+`', '1.0.0', '`+run+`');`)
	if state != "" {
		mustExec(x.T, x.pool, `INSERT INTO "Triage" (uuid, "findingUuid", "createdAt", "lastObserved", seen, "analysisState", "cvssScore", "triageAutomated")
			VALUES ('t-`+id+`', '`+id+`', 1700000000000, 1, true, '`+state+`', '7.5', true);`)
	}
	if more != "" {
		mustExec(x.T, x.pool, more)
	}
}

func (x *archiveFixture) want(what string, states map[string]string) {
	x.Helper()
	for id, w := range states {
		if got := latestTriage(x.T, x.pool, id); got != w {
			x.Errorf("%s: %s is %q, want %q", what, id, got, w)
		}
	}
}

func (x *archiveFixture) reconcile(org, repo string) ArchiveResult {
	x.Helper()
	r, err := x.eng.ReconcileArchivedRepository(context.Background(), x.pool, org, repo, SystemActor("test"))
	if err != nil || r.MintError != nil {
		x.Fatalf("reconcile %s: %v, mint %v", repo, err, r.MintError)
	}
	return r
}

const setArchived = `UPDATE "GitHubAppInstallationRepo" SET archived = `

func TestDBArchivedApplyOnIngest(t *testing.T) {
	x := newArchiveFixture(t)
	x.finding("a", org, "r1", "acme/old", "SCA", "in_triage", "")
	x.finding("b", org, "r1", "", "SAST", "affected", "") // the repository is on the run only
	x.finding("c", org, "r1", "acme/old", "SCA", "", "")
	x.finding("sec", org, "r1", "acme/old", "SECRETS", "in_triage", "")
	x.finding("cred", org, "r1", "acme/old", "SAST", "in_triage", `UPDATE "Finding" SET cwes = '[798]' WHERE uuid = 'cred'`)
	x.finding("cwe", org, "r1", "acme/old", "SAST", "in_triage", `UPDATE "Finding" SET cwes = '[1798]' WHERE uuid = 'cwe'`)
	x.finding("live", org, "r2", "acme/live", "SCA", "in_triage", "")
	for _, run := range []string{"r1", "r2"} {
		res, err := x.eng.Apply(context.Background(), x.pool, Scope{OrgID: org, ScannerRunUuid: run, CallSite: "test", Actor: cliActor})
		if err != nil || res.ArchiveError != nil || res.Archive.MintError != nil {
			t.Fatalf("apply: %v, %v, %v", err, res.ArchiveError, res.Archive.MintError)
		}
	}
	x.want("ingest", map[string]string{"a": ArchivedState, "b": ArchivedState, "c": ArchivedState, "cwe": ArchivedState,
		"sec": "in_triage", "cred": "in_triage", "live": "in_triage"})
	if got := scalar[string](t, x.pool, `SELECT "cvssScore" FROM "Triage" WHERE "findingUuid" = 'a' ORDER BY "createdAt" DESC LIMIT 1`); got != "7.5" {
		t.Errorf("the score is lost: %q", got)
	}
	if len(x.put.docs) != 1 {
		t.Fatalf("%d documents, want 1", len(x.put.docs))
	}
	for _, d := range x.put.docs {
		var doc struct {
			Components []struct {
				Pedigree struct {
					Notes   string
					Commits []struct{ UID, URL string }
				}
			}
			Vulnerabilities []struct{ Analysis struct{ State string } }
		}
		if err := json.Unmarshal(d, &doc); err != nil {
			t.Fatal(err)
		}
		if len(doc.Vulnerabilities) != 4 || doc.Vulnerabilities[0].Analysis.State != ArchivedVEXState {
			t.Errorf("vulnerabilities: %+v", doc.Vulnerabilities)
		}
		p := doc.Components[0].Pedigree
		if !strings.Contains(p.Notes, "github.com/acme/old is archived") || len(p.Commits) != 1 || p.Commits[0].UID != "abc123" {
			t.Errorf("pedigree: %+v", p)
		}
	}
	if r := x.reconcile(org, "acme/old"); r.Resolved+r.Reopened != 0 {
		t.Errorf("a second pass changed %+v", r)
	}
}

// Reopening takes back what this rule did and nothing else.
func TestDBArchivedReopensOnlyItsOwn(t *testing.T) {
	x := newArchiveFixture(t)
	// Decided before the repository was archived.
	for id, state := range map[string]string{"fixed": "fixed", "resolved": "resolved", "na": "not_affected", "fp": "false_positive", "supp": "suppressed", "expl": "exploitable",
		"ped": ArchivedVEXState} {
		x.finding(id, org, "r1", "acme/old", "SCA", state, "")
	}
	x.finding("person", org, "r1", "acme/old", "SCA", "affected", `UPDATE "Triage" SET "memberUuid" = 'm', "triageAutomated" = false WHERE uuid = 't-person'`)
	// Open, and resolved by the rule. "later-*" are resolved another way after that.
	later := map[string]string{
		"later-person":  `UPDATE "Triage" SET "analysisState" = 'resolved', "analysisJustification" = NULL, "memberUuid" = 'm', "triageAutomated" = false WHERE %s`,
		"later-same":    `UPDATE "Triage" SET "memberUuid" = 'm', "triageAutomated" = false WHERE %s`,
		"later-gone":    `UPDATE "Triage" SET "analysisState" = 'not_affected', "analysisJustification" = 'vulnerable_code_not_present', "disappearedAt" = 5 WHERE "findingUuid" = '%f'`,
		"later-malware": `UPDATE "Triage" SET "analysisState" = 'not_affected' WHERE "findingUuid" = '%f'`,
		"later-vex":     `INSERT INTO "Triage" (uuid, "findingUuid", "createdAt", "lastObserved", seen, "analysisState", "triageAutomated") VALUES ('v', '%f', 1900000000000, 1, false, 'resolved', true)`,
	}
	for id := range later {
		x.finding(id, org, "r1", "acme/old", "SCA", "in_triage", "")
	}
	x.finding("plain", org, "r1", "acme/old", "SCA", "in_triage", "")
	x.finding("scanner", org, "r1", "acme/old", "SCA", "affected", `UPDATE "Triage" SET "analysisDetail" = 'reached', "analysisJustification" = 'j', "triagedAt" = 9 WHERE uuid = 't-scanner'`)

	if r := x.reconcile(org, "acme/old"); r.Resolved != len(later)+2 {
		t.Fatalf("resolved %d, want %d", r.Resolved, len(later)+2)
	}
	x.want("archived", map[string]string{"fixed": "fixed", "resolved": "resolved", "na": "not_affected", "fp": "false_positive", "supp": "suppressed", "expl": "exploitable",
		"person": "affected", "plain": ArchivedState, "scanner": ArchivedState})
	for id, sql := range later {
		newest := `uuid = (SELECT uuid FROM "Triage" WHERE "findingUuid" = '` + id + `' ORDER BY "createdAt" DESC LIMIT 1)`
		mustExec(t, x.pool, strings.NewReplacer("%s", newest, "%f", id).Replace(sql))
	}

	mustExec(t, x.pool, setArchived+`false`)
	if r := x.reconcile(org, "acme/old"); r.Reopened != 2 || len(r.Minted) != 1 {
		t.Fatalf("reopened %+v, want plain and scanner and one document", r)
	}
	x.want("unarchived", map[string]string{"fixed": "fixed", "resolved": "resolved", "na": "not_affected", "fp": "false_positive", "supp": "suppressed", "expl": "exploitable",
		"ped": ArchivedVEXState, "person": "affected", "plain": "in_triage", "scanner": "affected",
		"later-person": "resolved", "later-same": ArchivedState, "later-gone": "not_affected", "later-malware": "not_affected", "later-vex": "resolved"})
	if got := scalar[string](t, x.pool, `SELECT concat_ws(' ', "analysisDetail", "analysisJustification", "triagedAt", "triageAutomated") FROM "Triage" WHERE "findingUuid" = 'scanner' ORDER BY "createdAt" DESC LIMIT 1`); got != "reached j 9 t" {
		t.Errorf("the scanner's verdict came back as %q", got)
	}

	// Archived, and back, a second time.
	mustExec(t, x.pool, setArchived+`true`)
	x.reconcile(org, "acme/old")
	x.want("archived again", map[string]string{"plain": ArchivedState, "scanner": ArchivedState, "later-person": "resolved"})
	mustExec(t, x.pool, setArchived+`false`)
	x.reconcile(org, "acme/old")
	x.want("unarchived again", map[string]string{"plain": "in_triage", "scanner": "affected", "later-person": "resolved", "ped": ArchivedVEXState})
}

func TestDBArchivedSettingTurnsItOffAndOn(t *testing.T) {
	x := newArchiveFixture(t)
	x.finding("a", org, "r1", "acme/old", "SCA", "in_triage", "")
	x.finding("done", org, "r1", "acme/old", "SCA", "resolved", "")
	sweep := func() {
		t.Helper()
		if _, err := x.eng.ReconcileArchived(context.Background(), x.pool, org, SystemActor("test")); err != nil {
			t.Fatal(err)
		}
	}
	sweep()
	x.want("on", map[string]string{"a": ArchivedState, "done": "resolved"})
	mustExec(t, x.pool, `UPDATE "VdbOrganization" SET "resolveArchivedRepos" = false WHERE uuid = 'tenant-1'`)
	sweep()
	x.want("off", map[string]string{"a": "in_triage", "done": "resolved"})
	sweep()
	x.want("still off", map[string]string{"a": "in_triage"})
	mustExec(t, x.pool, `UPDATE "VdbOrganization" SET "resolveArchivedRepos" = true WHERE uuid = 'tenant-1'`)
	sweep()
	x.want("on again", map[string]string{"a": ArchivedState, "done": "resolved"})
}

func TestDBArchivedForgesAndOrganizations(t *testing.T) {
	x := newArchiveFixture(t)
	mustExec(t, x.pool, `
		INSERT INTO "GitHubRepository" VALUES (1, 'https://github.com/', 'Pub/Gone', false, 'public', true), (2, 'https://github.com/', 'pub/secret', true, 'private', true),
			(3, 'https://github.com/', 'acme/live', false, 'public', true);
		INSERT INTO "ForgeConnection" VALUES ('tenant-1', -3, 'active', NULL);
		INSERT INTO "GitHubAppInstallationRepo" VALUES (-3, 9, 'team', 'tool', 'gitlab.com/team/tool', 'gitlab.com', true);
		INSERT INTO "ScannerRun" (uuid, "createdAt", "orgId", "repoName", "githubRepositoryId") VALUES ('p1', 1, 'org-2', 'pub/gone', 1), ('p2', 1, 'org-2', 'pub/secret', 2),
			('o1', 1, 'org-2', 'acme/old', NULL), ('cb', 1, 'org-1', 'acme/old', NULL), ('gl', 1, 'org-1', 'team/tool', NULL), ('mon', 2, 'org-1', 'team/tool', NULL);
		INSERT INTO "CliScanEnvironment" (uuid, "orgId", "scannerRunUuid", "createdAt", "gitRemotes") VALUES ('e3', 'org-1', 'cb', 1, '["https://codeberg.org/acme/old"]'),
			('e4', 'org-1', 'gl', 1, '["https://gitlab.com/team/tool.git"]'), ('e5', 'org-2', 'o1', 1, '["https://github.com/acme/old"]');`)
	x.finding("pub", "org-2", "p1", "pub/gone", "SCA", "in_triage", "")
	x.finding("priv", "org-2", "p2", "pub/secret", "SCA", "in_triage", "")
	x.finding("other-org", "org-2", "o1", "acme/old", "SCA", "in_triage", "")
	x.finding("gh", org, "r1", "acme/old", "SCA", "in_triage", "")
	x.finding("codeberg", org, "cb", "acme/old", "SCA", "in_triage", "")
	x.finding("gitlab", org, "gl", "team/tool", "SCA", "in_triage", "")
	x.finding("monitor", org, "mon", "team/tool", "SCA", "in_triage", "")
	x.finding("conn-wins", org, "r2", "acme/live", "SCA", "in_triage", "")
	if _, err := x.eng.ReconcileArchived(context.Background(), x.pool, "", SystemActor("test")); err != nil {
		t.Fatal(err)
	}
	x.want("sweep", map[string]string{
		"pub": ArchivedState, "gh": ArchivedState, "gitlab": ArchivedState, "monitor": ArchivedState,
		"priv":      "in_triage", // somebody's private record says nothing to others
		"other-org": "in_triage", // the other organization's connection does not count
		"codeberg":  "in_triage", // same name, another forge
		"conn-wins": "in_triage", // the connection is fresher than the public record
	})
}

// Our own document, uploaded, is not somebody else's claim that it is fixed.
func TestDBArchivedDocumentReadBack(t *testing.T) {
	x := newArchiveFixture(t)
	x.finding("a", org, "r1", "acme/old", "SCA", "in_triage", "")
	x.reconcile(org, "acme/old")
	for _, d := range x.put.docs {
		if _, err := x.eng.Ingest(context.Background(), x.pool, IngestInput{OrgID: org, Data: d, Repository: "acme/old", Actor: cliActor}); err != nil {
			t.Fatal(err)
		}
	}
	mustExec(t, x.pool, setArchived+`false`)
	x.reconcile(org, "acme/old")
	x.want("unarchived", map[string]string{"a": "in_triage"})
}

// An on-prem database has no tables for forge connections. The public record counts.
func TestDBArchivedWithoutConnections(t *testing.T) {
	x := newArchiveFixture(t)
	mustExec(t, x.pool, `DROP TABLE "GitHubAppInstallationRepo", "ForgeConnection";
		INSERT INTO "GitHubRepository" (id, "hostUrl", "fullName", archived) VALUES (1, 'https://github.com/', 'acme/old', true);
		UPDATE "ScannerRun" SET "githubRepositoryId" = 1 WHERE uuid = 'r1';`)
	x.finding("a", org, "r1", "acme/old", "SCA", "in_triage", "")
	x.finding("live", org, "r2", "acme/live", "SCA", "in_triage", "")
	for _, c := range []struct{ archived, want string }{{"true", ArchivedState}, {"false", "in_triage"}} {
		mustExec(t, x.pool, `UPDATE "GitHubRepository" SET archived = `+c.archived)
		if r, err := x.eng.ReconcileArchived(context.Background(), x.pool, "", SystemActor("test")); err != nil || r.MintError != nil {
			t.Fatalf("archived %s: %v, mint %v", c.archived, err, r.MintError)
		}
		x.want("archived "+c.archived, map[string]string{"a": c.want, "live": "in_triage"})
	}
}
