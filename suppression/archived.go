package suppression

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	vdbcdx "github.com/Vulnetix/vdb-cyclonedx"
	"github.com/Vulnetix/vdb-cyclonedx/vexrules"
)

// A finding in an archived repository is resolved: nobody can change the code,
// and nobody builds from it. The engine mints a CycloneDX VEX document with the
// state resolved_with_pedigree, whose component pedigree names the repository and
// its last commit, and takes it back when the repository is unarchived or the
// organization turns the setting off.
//
// The Triage row says resolved, as for the findings of a retired host in
// vdb-site: the lists and counts take a state they do not know for an open one.
//
// Taking it back must never open a finding that was resolved another way. The
// rule therefore never changes an existing Triage row. It adds one that carries
// ArchivedJustification, and reopening looks only at findings whose NEWEST row
// still is that row, unchanged (archivedRow). A person, a later scan, a VEX
// statement or a malware mark either adds a newer row or changes the state or
// the justification of this one, and from then on the finding is theirs.
const (
	// ArchivedState is the Triage.analysisState the rule writes, and
	// ArchivedVEXState the CycloneDX state in the document.
	ArchivedState    = "resolved"
	ArchivedVEXState = "resolved_with_pedigree"
	// ArchivedJustification is the sentinel in Triage.analysisJustification.
	// Nothing else may write it: it is how a resolution by this rule is told
	// apart from every other one. The partial index
	// Triage_repository_archived_idx names it too.
	ArchivedJustification = "repository_archived"

	archivedVEXTool = "vulnesis-repository-archive"
	// archivedProperty marks a statement this rule minted, so that the
	// document is not read back as somebody's own claim that it is fixed.
	archivedProperty = "vulnesis:repository-archive"
	// archivedChunk is how many findings one transaction of a reconcile takes.
	archivedChunk = 2000
)

// archivedRow is true for a Triage row t that this rule wrote and nobody
// changed since.
const archivedRow = `(t."analysisState" = '` + ArchivedState + `' AND t."analysisJustification" = '` + ArchivedJustification + `' AND t."triageAutomated"
	AND t."memberUuid" IS NULL AND t."disappearedAt" IS NULL)`

// undecidedRow is true when the newest Triage row t (NULL when there is none)
// holds no decision. "affected" from a scanner is its own verdict, from a
// person it is a decision. "exploitable" only comes from a person or from the
// organization's own VEX, so it always is one.
const undecidedRow = `(t.uuid IS NULL OR t."analysisState" IN ('', 'in_triage', 'under_investigation')
	OR (t."analysisState" = 'affected' AND t."triageAutomated" AND t."memberUuid" IS NULL))`

// archivableFinding is true for a Finding f the rule may resolve. A leaked
// secret works until somebody revokes it, wherever it was found, so secrets
// stay open; so do hard-coded credentials that a code scanner reports (CWE-259,
// 321, 798). Cloud and attack surface findings are about what is running, not
// about the repository.
const archivableFinding = `(lower(f.category) NOT IN ('secrets', 'secret', 'cloud', 'surface')
	AND COALESCE(f.cwes, '') !~ '(^|[^0-9])(259|321|798)([^0-9]|$)')`

const newestTriage = `LEFT JOIN LATERAL (SELECT * FROM "Triage" x WHERE x."findingUuid" = f.uuid ORDER BY x."createdAt" DESC LIMIT 1) t ON true`

// findingRepo is the repository of a Finding f: its own, or the one of its run
// sr. Several writers only record it on the run.
const findingRepo = `COALESCE(NULLIF(f."repoName", ''), sr."repoName", '')`

// RepositoryArchive is one repository and what its forge says about it.
type RepositoryArchive struct {
	Host string // "" when the scan did not say
	Name string
	// Source is "connection" or "public", where the answer comes from.
	Source   string
	Archived bool
}

// Label names the repository for a person.
func (r RepositoryArchive) Label() string {
	if r.Host == "" {
		return r.Name
	}
	return r.Host + "/" + r.Name
}

// ArchiveResult counts what the rule changed.
type ArchiveResult struct {
	Resolved int
	Reopened int
	Minted   []MintedVEX
	// MintError is set when the findings changed but the VEX that says so
	// could not be written.
	MintError error
}

func (r *ArchiveResult) add(o ArchiveResult) {
	r.Resolved += o.Resolved
	r.Reopened += o.Reopened
	r.Minted = append(r.Minted, o.Minted...)
	if r.MintError == nil {
		r.MintError = o.MintError
	}
}

// IsArchiveStatement reports whether this rule minted the statement.
func IsArchiveStatement(s vexrules.Statement) bool {
	return s.Raw.CDXProperties[archivedProperty] != ""
}

// archivedFinding is a finding with what is known about its repository.
type archivedFinding struct {
	findingRow
	Remotes, CIServer, CIRepo string
	GitHubRepo                bool // the run is linked to a github.com repository row
	Source                    string
	// OtherHost is the host other runs of the repository name, when they agree.
	OtherHost string
}

const archivedFindingCols = `f.uuid, f."findingId", f.category, COALESCE(f.purl,''), COALESCE(f."packageName",''),
	COALESCE(f."packageVersion",''), ` + findingRepo + `, COALESCE(f."scannerRunUuid",''),
	COALESCE(ce."gitRemotes",''), COALESCE(ce."ciServerUrl",''), COALESCE(ce."ciRepository",''),
	sr."githubRepositoryId" IS NOT NULL, COALESCE(f."repoSource",'')`

const archivedFindingFrom = ` FROM "Finding" f
	LEFT JOIN "ScannerRun" sr ON sr.uuid = f."scannerRunUuid"
	LEFT JOIN "CliScanEnvironment" ce ON ce."scannerRunUuid" = f."scannerRunUuid"
	` + newestTriage

func scanArchived(rows pgx.Rows) ([]archivedFinding, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (archivedFinding, error) {
		var a archivedFinding
		err := row.Scan(&a.UUID, &a.FindingID, &a.Category, &a.Purl, &a.PackageName, &a.PackageVersion, &a.Repo, &a.ScannerRun,
			&a.Remotes, &a.CIServer, &a.CIRepo, &a.GitHubRepo, &a.Source)
		return a, err
	})
}

// repository is the forge host and the full name. Finding.repoName has no host,
// so acme/app on two forges reads the same; the run knows which one it was. The
// host is "" when it does not.
func (a archivedFinding) repository() RepositoryArchive {
	name := strings.Trim(a.Repo, "/")
	// A repository on another forge can be stored under its key, host/owner/name.
	if host, rest, ok := strings.Cut(name, "/"); ok && strings.Contains(host, ".") && strings.Contains(rest, "/") {
		return RepositoryArchive{Host: strings.ToLower(host), Name: rest}
	}
	r := RepositoryArchive{Name: name}
	if a.CIRepo != "" && strings.EqualFold(a.CIRepo, name) {
		if r.Host, _ = splitRemote(a.CIServer + "/x/x"); r.Host == "" {
			r.Host = "github.com"
		}
		return r
	}
	var remotes []string
	_ = json.Unmarshal([]byte(a.Remotes), &remotes)
	for _, remote := range remotes {
		if host, path := splitRemote(remote); host != "" && strings.EqualFold(path, name) {
			r.Host = host
			return r
		}
	}
	if a.GitHubRepo || a.Source == "github" {
		r.Host = "github.com"
	}
	if r.Host == "" {
		r.Host = a.OtherHost
	}
	return r
}

// hostsFromOtherRuns fills OtherHost. A monitor run has no git environment of its
// own, but the scan it follows had one.
func hostsFromOtherRuns(ctx context.Context, tx pgx.Tx, orgID string, findings []archivedFinding) error {
	var names []string
	for _, f := range findings {
		if f.repository().Host == "" && !slices.Contains(names, f.Repo) {
			names = append(names, f.Repo)
		}
	}
	if len(names) == 0 {
		return nil
	}
	// The newest runs are enough: one repository can have tens of thousands.
	rows, err := tx.Query(ctx, `SELECT DISTINCT want.name, COALESCE(ce."gitRemotes", ''), COALESCE(ce."ciServerUrl", ''), COALESCE(ce."ciRepository", '')
		  FROM unnest($2::text[]) AS want(name)
		  JOIN LATERAL (SELECT sr.uuid FROM "ScannerRun" sr WHERE sr."orgId" = $1 AND sr."repoName" = want.name
		                 ORDER BY sr."createdAt" DESC LIMIT 200) run ON true
		  JOIN "CliScanEnvironment" ce ON ce."scannerRunUuid" = run.uuid`, orgID, names)
	if err != nil {
		return err
	}
	runs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (a archivedFinding, err error) {
		err = row.Scan(&a.Repo, &a.Remotes, &a.CIServer, &a.CIRepo)
		return a, err
	})
	if err != nil {
		return err
	}
	hosts, differ := map[string]string{}, map[string]bool{}
	for _, r := range runs {
		h := r.repository().Host
		if h == "" {
			continue
		}
		if known, ok := hosts[r.Repo]; ok && known != h {
			differ[r.Repo] = true
		}
		hosts[r.Repo] = h
	}
	for i, f := range findings {
		if !differ[f.Repo] {
			findings[i].OtherHost = hosts[f.Repo]
		}
	}
	return nil
}

// splitRemote reads a git remote in any common form into host (with a port that
// is not the scheme's own) and path.
func splitRemote(remote string) (host, path string) {
	s := strings.TrimSpace(remote)
	if !strings.Contains(s, "://") {
		// git@host:owner/repo.git
		h, p, ok := strings.Cut(s, ":")
		if !ok {
			return "", ""
		}
		s = "ssh://" + h + "/" + strings.TrimPrefix(p, "/")
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return "", ""
	}
	host = strings.ToLower(u.Hostname())
	// The port of an ssh remote says nothing about where the forge answers.
	if p := u.Port(); p != "" && (u.Scheme == "http" && p != "80" || u.Scheme == "https" && p != "443") {
		host += ":" + p
	}
	return host, strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git")
}

// archiveEnabled reads the organization's setting. It is on unless the
// organization turned it off.
func archiveEnabled(ctx context.Context, tx pgx.Tx, orgID string) (on bool, err error) {
	err = tx.QueryRow(ctx, `SELECT COALESCE(bool_and("resolveArchivedRepos"), true) FROM "VdbOrganization"
		WHERE "saasOrgId" = $1 AND "tenantOrgId" IS NULL`, orgID).Scan(&on)
	return on, err
}

// hasConnections reports whether the database stores forge connections. An on-prem
// one does not have the tables, and only the public record counts there.
func hasConnections(ctx context.Context, tx pgx.Tx) (ok bool, err error) {
	err = tx.QueryRow(ctx, `SELECT to_regclass('"GitHubAppInstallationRepo"') IS NOT NULL AND to_regclass('"ForgeConnection"') IS NOT NULL`).Scan(&ok)
	return ok, err
}

// connectedRepoSQL is what the organization's own forge connections say about
// the keys in $2. Every connection that reaches the repository has to agree.
const connectedRepoSQL = `
	SELECT r."fullNameLower", bool_and(r."archived")
	  FROM "GitHubAppInstallationRepo" r
	 WHERE r."fullNameLower" = ANY($2) AND EXISTS (
	       SELECT 1 FROM "VdbOrganization" o
	        WHERE o."saasOrgId" = $1 AND o."tenantOrgId" IS NULL AND (
	              EXISTS (SELECT 1 FROM "GitHubAppInstallation" i WHERE i."tenantUuid" = o.uuid
	                         AND i."installationId" = r."installationId" AND i."status" <> 'deleted')
	           OR EXISTS (SELECT 1 FROM "ForgeConnection" c WHERE c."tenantOrgId" = o.uuid AND c."deletedAt" IS NULL
	                         AND c."connectionKey" = r."installationId" AND c."status" <> 'deleted')))
	 GROUP BY 1`

// hostlessRepoSQL is the same for names whose host is not known: $2 are owner/name.
// Two connections can reach different repositories of that name, and then all of
// them have to be archived.
const hostlessRepoSQL = `
	SELECT lower(r."ownerLogin" || '/' || r."name"), bool_and(r."archived")
	  FROM "VdbOrganization" o
	  JOIN LATERAL (
	       SELECT i."installationId" AS key FROM "GitHubAppInstallation" i WHERE i."tenantUuid" = o.uuid AND i."status" <> 'deleted'
	       UNION
	       SELECT c."connectionKey" FROM "ForgeConnection" c WHERE c."tenantOrgId" = o.uuid AND c."deletedAt" IS NULL AND c."status" <> 'deleted') k ON true
	  JOIN "GitHubAppInstallationRepo" r ON r."installationId" = k.key
	 WHERE o."saasOrgId" = $1 AND o."tenantOrgId" IS NULL AND lower(r."ownerLogin" || '/' || r."name") = ANY($2)
	 GROUP BY 1`

// publicRepoSQL is the public record of the repositories. A private row was read
// with somebody's credentials and is never used for another organization.
const publicRepoSQL = `
	SELECT lower(g."hostUrl") || lower(g."fullName"), g."archived"
	  FROM "GitHubRepository" g
	  JOIN unnest($1::text[], $2::text[]) AS want(host, name)
	    ON lower(g."fullName") = want.name AND g."hostUrl" = want.host
	 WHERE NOT g."private" AND g."visibility" = 'public'`

// archivedState answers for each repository whether it is archived. The
// organization's connection knows best; without one the public record counts.
// A repository nobody knows is not archived.
func archivedState(ctx context.Context, tx pgx.Tx, orgID string, repos []RepositoryArchive) (map[RepositoryArchive]RepositoryArchive, error) {
	key := func(r RepositoryArchive) string {
		// As forge.RepoKey in vdb-site: github.com has no host in its key.
		if r.Host == "github.com" {
			return strings.ToLower(r.Name)
		}
		return strings.ToLower(r.Host + "/" + r.Name)
	}
	collect := func(sql string, args ...any) (map[string]bool, error) {
		rows, err := tx.Query(ctx, sql, args...)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		out := map[string]bool{}
		for rows.Next() {
			var k string
			var archived bool
			if err := rows.Scan(&k, &archived); err != nil {
				return nil, err
			}
			out[k] = archived
		}
		return out, rows.Err()
	}
	out := map[RepositoryArchive]RepositoryArchive{}
	var keys, hostless []string
	for _, r := range repos {
		switch {
		case !strings.Contains(r.Name, "/"): // a bare name is a folder or a host
		case r.Host == "":
			hostless = append(hostless, strings.ToLower(r.Name))
		default:
			keys = append(keys, key(r))
		}
	}
	connections, err := hasConnections(ctx, tx)
	if err != nil {
		return nil, err
	}
	if connections && len(hostless) > 0 {
		byName, err := collect(hostlessRepoSQL, orgID, hostless)
		if err != nil {
			return nil, fmt.Errorf("connected repositories by name: %w", err)
		}
		for _, r := range repos {
			if archived, ok := byName[strings.ToLower(r.Name)]; ok && r.Host == "" {
				out[r] = RepositoryArchive{Name: r.Name, Source: "connection", Archived: archived}
			}
		}
	}
	if len(keys) == 0 {
		return out, nil
	}
	var connected map[string]bool
	if connections {
		if connected, err = collect(connectedRepoSQL, orgID, keys); err != nil {
			return nil, fmt.Errorf("connected repositories: %w", err)
		}
	}
	var hosts, names []string
	for _, r := range repos {
		if archived, ok := connected[key(r)]; r.Host != "" && ok {
			out[r] = RepositoryArchive{Host: r.Host, Name: r.Name, Source: "connection", Archived: archived}
		} else if r.Host != "" && strings.Contains(r.Name, "/") {
			hosts, names = append(hosts, "https://"+r.Host+"/"), append(names, strings.ToLower(r.Name))
		}
	}
	if len(hosts) == 0 {
		return out, nil
	}
	public, err := collect(publicRepoSQL, hosts, names)
	if err != nil {
		return nil, fmt.Errorf("public repositories: %w", err)
	}
	for _, r := range repos {
		if _, ok := out[r]; ok {
			continue
		}
		if archived, ok := public["https://"+r.Host+"/"+strings.ToLower(r.Name)]; ok && r.Host != "" {
			out[r] = RepositoryArchive{Host: r.Host, Name: r.Name, Source: "public", Archived: archived}
		}
	}
	return out, nil
}

// settleArchived brings the findings in line with their repositories: open ones
// of an archived repository are resolved, ones this rule resolved are reopened
// when the repository is not archived any more. db is a transaction or a pool;
// the work is in a savepoint or transaction of its own.
func (e *Engine) settleArchived(ctx context.Context, db Beginner, orgID string, findingUuids []string, actor vexrules.Identity) (ArchiveResult, error) {
	var res ArchiveResult
	if len(findingUuids) == 0 {
		return res, nil
	}
	tx, err := db.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rows, err := tx.Query(ctx, `SELECT `+archivedFindingCols+archivedFindingFrom+`
		WHERE f."orgId" = $1 AND f.uuid = ANY($2) AND `+findingRepo+` LIKE '%/%'
		  AND (`+archivedRow+` OR (`+undecidedRow+` AND `+archivableFinding+`))
		ORDER BY f.uuid`, orgID, findingUuids)
	if err != nil {
		return res, fmt.Errorf("load findings: %w", err)
	}
	findings, err := scanArchived(rows)
	if err != nil {
		return res, fmt.Errorf("load findings: %w", err)
	}
	if len(findings) == 0 {
		return res, tx.Commit(ctx)
	}
	on, err := archiveEnabled(ctx, tx, orgID)
	if err != nil {
		return res, fmt.Errorf("setting: %w", err)
	}
	if err := hostsFromOtherRuns(ctx, tx, orgID, findings); err != nil {
		return res, fmt.Errorf("hosts: %w", err)
	}
	var repos []RepositoryArchive
	for _, f := range findings {
		if r := f.repository(); !slices.Contains(repos, r) {
			repos = append(repos, r)
		}
	}
	states, err := archivedState(ctx, tx, orgID, repos)
	if err != nil {
		return res, err
	}
	resolve, reopen := map[RepositoryArchive][]archivedFinding{}, map[RepositoryArchive][]archivedFinding{}
	var resolveIDs, resolveDetails, reopenIDs []string
	for _, f := range findings {
		r := f.repository()
		if st, ok := states[r]; ok && st.Archived && on {
			resolve[r] = append(resolve[r], f)
			resolveIDs = append(resolveIDs, f.UUID)
			resolveDetails = append(resolveDetails, archivedDetail(st))
			continue
		}
		reopen[r] = append(reopen[r], f)
		reopenIDs = append(reopenIDs, f.UUID)
	}

	// The finding is locked before its triage, as everywhere, and the newest row
	// is judged again under the lock: somebody may have decided meanwhile.
	now := e.now()
	nowMs := now * 1000
	change := func(ids []string, sql string, args ...any) (map[string]bool, error) {
		done := map[string]bool{}
		if len(ids) == 0 {
			return done, nil
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM "Finding" WHERE uuid = ANY($1) ORDER BY uuid FOR NO KEY UPDATE`, ids); err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM "Triage" WHERE "findingUuid" = ANY($1) ORDER BY uuid FOR UPDATE`, ids); err != nil {
			return nil, err
		}
		rows, err := tx.Query(ctx, sql, append([]any{ids, nowMs}, args...)...)
		if err != nil {
			return nil, err
		}
		changed, err := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, id := range changed {
			done[id] = true
		}
		return done, err
	}
	resolved, err := change(resolveIDs, resolveArchivedSQL, resolveDetails)
	if err != nil {
		return res, fmt.Errorf("resolve: %w", err)
	}
	reopened, err := change(reopenIDs, reopenArchivedSQL)
	if err != nil {
		return res, fmt.Errorf("reopen: %w", err)
	}
	res.Resolved, res.Reopened = len(resolved), len(reopened)
	if res.Resolved+res.Reopened == 0 {
		return res, tx.Commit(ctx)
	}

	// As in record: a document that cannot be stored does not undo the decision.
	sp, err := tx.Begin(ctx)
	if err != nil {
		return ArchiveResult{}, err
	}
	var minted []MintedVEX
	mintAll := func(groups map[RepositoryArchive][]archivedFinding, done map[string]bool, archived bool) error {
		for _, r := range repos {
			fs := slices.DeleteFunc(slices.Clone(groups[r]), func(f archivedFinding) bool { return !done[f.UUID] })
			if len(fs) == 0 {
				continue
			}
			m, err := e.mintArchived(ctx, sp, orgID, r, states[r], archived, on, fs, actorOf(actor), now)
			if err != nil {
				return err
			}
			minted = append(minted, m)
		}
		return nil
	}
	if err = mintAll(resolve, resolved, true); err == nil {
		err = mintAll(reopen, reopened, false)
	}
	if err == nil {
		err = sp.Commit(ctx)
	}
	if err != nil {
		_ = sp.Rollback(ctx)
		res.MintError = err
	} else {
		res.Minted = minted
	}
	return res, tx.Commit(ctx)
}

// triageCopyCols are the columns a new Triage row takes over from the one before
// it. Readers use the newest row, so a row without the scores would lose them.
const triageCopyCols = `"artifactUuid", seen, "seenAt", "cvssVector", "cvssScore", "cvssSource", "cwssVector", "cwssScore",
	"epssPercentile", "epssScore", remediation, "cvssTemporalVector", "cvssTemporalScore"`

func triageCopy(alias string) string {
	cols := strings.Split(triageCopyCols, ",")
	for i, c := range cols {
		c = alias + "." + strings.TrimSpace(c)
		if strings.HasSuffix(c, ".seen") {
			c = "COALESCE(" + c + ", false)"
		}
		cols[i] = c
	}
	return strings.Join(cols, ", ")
}

// resolveArchivedSQL: $1 findings, $2 now in ms, $3 the detail of each.
var resolveArchivedSQL = `
	INSERT INTO "Triage" (uuid, "findingUuid", "createdAt", "lastObserved", "triagedAt", "analysisState", "analysisJustification",
		"analysisDetail", "triageAutomated", ` + triageCopyCols + `)
	SELECT gen_random_uuid()::text, f.uuid, GREATEST($2::bigint, COALESCE(t."createdAt", 0) + 1), $2, $2,
	       '` + ArchivedState + `', '` + ArchivedJustification + `', want.detail, true, ` + triageCopy("t") + `
	  FROM unnest($1::text[], $3::text[]) AS want(id, detail)
	  JOIN "Finding" f ON f.uuid = want.id
	  ` + newestTriage + `
	 WHERE ` + undecidedRow + `
	RETURNING "findingUuid"`

// reopenArchivedSQL puts back what the newest row before this rule's said, all of
// it: $1 findings, $2 now in ms.
var reopenArchivedSQL = `
	INSERT INTO "Triage" (uuid, "findingUuid", "createdAt", "lastObserved", "triagedAt", "analysisState", "analysisJustification",
		"analysisResponse", "analysisDetail", "triageAutomated", "memberUuid", "disappearedAt", ` + triageCopyCols + `)
	SELECT gen_random_uuid()::text, f.uuid, GREATEST($2::bigint, t."createdAt" + 1), $2, p."triagedAt",
	       COALESCE(p."analysisState", 'in_triage'), p."analysisJustification", p."analysisResponse", p."analysisDetail",
	       COALESCE(p."triageAutomated", true), p."memberUuid", p."disappearedAt", ` + triageCopy("t") + `
	  FROM unnest($1::text[]) AS want(id)
	  JOIN "Finding" f ON f.uuid = want.id
	  ` + newestTriage + `
	  LEFT JOIN LATERAL (SELECT * FROM "Triage" b WHERE b."findingUuid" = f.uuid AND b."createdAt" < t."createdAt"
	        AND b."analysisJustification" IS DISTINCT FROM '` + ArchivedJustification + `'
	      ORDER BY b."createdAt" DESC LIMIT 1) p ON true
	 WHERE ` + archivedRow + `
	RETURNING "findingUuid"`

func archivedDetail(r RepositoryArchive) string {
	where := "its public record"
	if r.Source == "connection" {
		where = "the connected forge"
	}
	return "The repository " + r.Label() + " is archived, as " + where + " says. It takes no more changes."
}

func reopenedDetail(r RepositoryArchive, on bool) string {
	if !on {
		return "The organization no longer resolves the findings of archived repositories, so this one is open again."
	}
	return "The repository " + r.Label() + " is not archived any more, so this finding is open again."
}

// mintArchived writes the CycloneDX VEX for the findings of one repository.
// resolved_with_pedigree asks for evidence in the component's pedigree: the note
// says what happened and the commit is the last one scanned.
func (e *Engine) mintArchived(ctx context.Context, tx pgx.Tx, orgID string, r, st RepositoryArchive, archived, on bool, findings []archivedFinding, actor actorColumns, now int64) (MintedVEX, error) {
	state, detail := ArchivedVEXState, archivedDetail(st)
	if !archived {
		state, detail = "in_triage", reopenedDetail(r, on)
	}
	out := make([]vdbcdx.VEXFinding, 0, len(findings))
	for _, f := range findings {
		eco, name, version := vdbcdx.ParsePurl(f.Purl)
		if name == "" {
			name, version = f.PackageName, f.PackageVersion
		}
		out = append(out, vdbcdx.VEXFinding{CVEID: f.FindingID, Package: name, Ecosystem: eco, InstalledVer: version,
			Status: state, Detail: detail, Properties: map[string]string{archivedProperty: state}})
	}
	g, grounded := groundRun(ctx, tx, orgID, findings[0].ScannerRun)
	var project *vdbcdx.AIBOMProject
	if grounded {
		project = &vdbcdx.AIBOMProject{Name: g.Repo, Version: g.Commit, Commit: g.Commit}
	}
	built, ok := vdbcdx.BuildCDXVEXDocument(out, vdbcdx.VEXOptions{
		ToolName:    archivedVEXTool,
		GeneratedAt: time.Unix(now, 0).UTC().Format(time.RFC3339),
		AuthorName:  firstNonEmpty(actor.Label, actor.ID, "Vulnesis"),
		Project:     project,
	}).(*vdbcdx.Document)
	if !ok {
		return MintedVEX{}, fmt.Errorf("build VEX: not a CycloneDX document")
	}
	if archived {
		pedigree := map[string]any{"notes": detail}
		if grounded {
			commit := map[string]string{"uid": g.Commit}
			if r.Host == "github.com" {
				commit["url"] = "https://github.com/" + r.Name + "/commit/" + g.Commit
			}
			pedigree["commits"] = []any{commit}
		}
		raw, err := json.Marshal(pedigree)
		if err != nil {
			return MintedVEX{}, err
		}
		for i := range built.Components {
			built.Components[i].Extra = map[string]json.RawMessage{"pedigree": raw}
		}
	}
	doc, err := json.MarshalIndent(built, "", "  ")
	if err != nil {
		return MintedVEX{}, err
	}
	if _, violations, err := vdbcdx.ValidateCycloneDX(doc); err != nil {
		return MintedVEX{}, fmt.Errorf("validate VEX: %w", err)
	} else if len(violations) > 0 {
		return MintedVEX{}, fmt.Errorf("VEX schema violation at %s: %s", violations[0].Path, violations[0].Message)
	}
	return e.storeVEX(ctx, tx, vexToStore{
		OrgID: orgID, Doc: doc, File: "repository-archive", DocumentID: "urn:vulnesis:repository-archive:" + uuid.NewString(),
		Tooling: archivedVEXTool, Grounding: g, Grounded: grounded, Repository: r.Name,
		Meta: map[string]any{"source": archivedVEXTool, "repository": r.Label(), "state": state},
	}, actor, now)
}

// ReconcileArchivedRepository brings all findings of one repository in line with
// whether it is archived. Call it when a forge says that it was archived or
// unarchived. pool must not be a transaction: each chunk commits on its own.
func (e *Engine) ReconcileArchivedRepository(ctx context.Context, pool Beginner, orgID, repoName string, actor vexrules.Identity) (ArchiveResult, error) {
	var res ArchiveResult
	if orgID == "" || !strings.Contains(repoName, "/") {
		return res, nil
	}
	ids, err := inTx(ctx, pool, func(tx pgx.Tx) ([]string, error) {
		// The newest row of each finding is what the console shows. What this rule
		// resolved is taken whole, because a newer scan can have left it behind.
		rows, err := tx.Query(ctx, `
			SELECT uuid FROM (
				SELECT DISTINCT ON (f."packageName", f."findingId") f.uuid
				  FROM "Finding" f WHERE f."orgId" = $1 AND f."repoName" = $2
				 ORDER BY f."packageName", f."findingId", f."createdAt" DESC) own
			UNION
			SELECT uuid FROM (
				SELECT DISTINCT ON (f."packageName", f."findingId") f.uuid
				  FROM "ScannerRun" sr JOIN "Finding" f ON f."scannerRunUuid" = sr.uuid AND f."orgId" = sr."orgId"
				 WHERE sr."orgId" = $1 AND sr."repoName" = $2 AND COALESCE(f."repoName", '') = ''
				 ORDER BY f."packageName", f."findingId", f."createdAt" DESC) byrun
			UNION
			SELECT f.uuid FROM "Triage" t JOIN "Finding" f ON f.uuid = t."findingUuid"
			  LEFT JOIN "ScannerRun" sr ON sr.uuid = f."scannerRunUuid"
			 WHERE t."analysisJustification" = '`+ArchivedJustification+`' AND f."orgId" = $1 AND `+findingRepo+` = $2
			 ORDER BY 1`, orgID, repoName)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowTo[string])
	})
	if err != nil {
		return res, fmt.Errorf("findings of %s: %w", repoName, err)
	}
	for chunk := range slices.Chunk(ids, archivedChunk) {
		r, err := e.settleArchived(ctx, pool, orgID, chunk, actor)
		if err != nil {
			return res, err
		}
		res.add(r)
	}
	return res, nil
}

// archiveCandidatesSQL lists the repositories that may be out of line: those a
// connection or the public record calls archived and that were scanned, and those
// with a resolution of this rule. $1 is an organization, or "" for all.
//
// The repositories are made distinct first. Comparing each of the many runs with
// each connected repository takes minutes.
func archiveCandidatesSQL(connected string) string {
	return `
	WITH scanned AS MATERIALIZED (
	       SELECT DISTINCT "orgId", "repoName", "githubRepositoryId" FROM "ScannerRun"
	        WHERE "repoName" LIKE '%/%' AND ($1 = '' OR "orgId" = $1)),
	     connected AS (` + connected + `)
	SELECT s."orgId", s."repoName" FROM scanned s JOIN connected c ON c.org = s."orgId" AND c.name = lower(s."repoName")
	UNION
	SELECT s."orgId", s."repoName" FROM scanned s JOIN "GitHubRepository" g ON g.id = s."githubRepositoryId"
	 WHERE g."archived" AND NOT g."private"
	UNION
	SELECT f."orgId", ` + findingRepo + `
	  FROM "Triage" t JOIN "Finding" f ON f.uuid = t."findingUuid" LEFT JOIN "ScannerRun" sr ON sr.uuid = f."scannerRunUuid"
	 WHERE t."analysisJustification" = '` + ArchivedJustification + `' AND ($1 = '' OR f."orgId" = $1)
	 ORDER BY 1, 2`
}

// archivedConnectedSQL are the archived repositories the connections reach, and
// noConnectedSQL is the same where there are no connections.
const (
	archivedConnectedSQL = `
	       SELECT DISTINCT o."saasOrgId" AS org, k.name
	         FROM "GitHubAppInstallationRepo" r
	         JOIN (SELECT "tenantUuid" AS tenant, "installationId" AS key FROM "GitHubAppInstallation" WHERE "status" <> 'deleted'
	               UNION
	               SELECT "tenantOrgId", "connectionKey" FROM "ForgeConnection" WHERE "deletedAt" IS NULL AND "status" <> 'deleted') c ON c.key = r."installationId"
	         JOIN "VdbOrganization" o ON o.uuid = c.tenant AND o."tenantOrgId" IS NULL AND o."saasOrgId" IS NOT NULL
	        CROSS JOIN LATERAL (VALUES (r."fullNameLower"), (lower(r."ownerLogin" || '/' || r."name"))) k(name)
	        WHERE r."archived"`
	noConnectedSQL = `SELECT NULL::text AS org, NULL::text AS name WHERE false`
)

// ReconcileArchived runs ReconcileArchivedRepository for every repository that may
// need it, of one organization (after it changed the setting) or of all ("", the
// sweep that catches what no forge told us). One that fails does not stop the rest.
func (e *Engine) ReconcileArchived(ctx context.Context, pool Beginner, orgID string, actor vexrules.Identity) (ArchiveResult, error) {
	type pair struct{ Org, Repo string }
	var res ArchiveResult
	pairs, err := inTx(ctx, pool, func(tx pgx.Tx) ([]pair, error) {
		connected := noConnectedSQL
		if ok, err := hasConnections(ctx, tx); err != nil {
			return nil, err
		} else if ok {
			connected = archivedConnectedSQL
		}
		rows, err := tx.Query(ctx, archiveCandidatesSQL(connected), orgID)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, pgx.RowToStructByPos[pair])
	})
	if err != nil {
		return res, fmt.Errorf("archived repositories: %w", err)
	}
	var first error
	for _, p := range pairs {
		r, err := e.ReconcileArchivedRepository(ctx, pool, p.Org, p.Repo, actor)
		res.add(r)
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if err != nil && first == nil {
			first = fmt.Errorf("%s: %w", p.Repo, err)
		}
	}
	return res, first
}

func inTx[T any](ctx context.Context, db Beginner, f func(pgx.Tx) (T, error)) (T, error) {
	var zero T
	tx, err := db.Begin(ctx)
	if err != nil {
		return zero, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	out, err := f(tx)
	if err != nil {
		return zero, err
	}
	return out, tx.Commit(ctx)
}
