package match

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// DistroEcosystem names the distribution an OS package's purl comes from, as
// an ecosystem MatchDependency restricts advisories to: "alpine", "debian",
// "ubuntu", "redhat", "rocky", "almalinux", "amazon", "suse", "fedora", "wolfi"
// or "arch". It returns "" for anything that is not a deb, rpm, apk or alpm
// package with a namespace or distro qualifier it knows.
//
// A distribution backports fixes without moving the upstream version, so
// libc6 2.36-9+deb12u4 can be fixed for a CVE whose upstream range still
// covers 2.36. Matching such a package against upstream ranges reports flaws
// the distribution already fixed; its own advisories carry its own versions.
func DistroEcosystem(purl string) string {
	s, ok := strings.CutPrefix(strings.TrimSpace(purl), "pkg:")
	if !ok {
		return ""
	}
	typ, rest, ok := strings.Cut(s, "/")
	if !ok {
		return ""
	}
	typ = strings.ToLower(typ)
	if typ != "deb" && typ != "rpm" && typ != "apk" && typ != "alpm" {
		return ""
	}
	// A package without a namespace names no distribution: pkg:deb/debianutils is
	// also a package of Ubuntu.
	path, _, _ := strings.Cut(rest, "?")
	path, _, _ = strings.Cut(path, "@")
	if p, err := url.PathUnescape(path); err == nil {
		path = p
	}
	namespace, _, ok := strings.Cut(path, "/")
	if !ok {
		namespace = ""
	}
	distro := ""
	if _, query, found := strings.Cut(rest, "?"); found {
		if q, err := url.ParseQuery(query); err == nil {
			distro = q.Get("distro")
		}
	}

	return distroName(strings.ToLower(namespace), strings.ToLower(distro))
}

func distroName(namespace, distro string) string {
	for _, v := range []string{distro, namespace} {
		switch {
		case v == "":
			continue
		case strings.HasPrefix(v, "alpine"):
			return "alpine"
		case strings.HasPrefix(v, "wolfi"), strings.HasPrefix(v, "chainguard"):
			return "wolfi"
		case strings.HasPrefix(v, "debian"):
			return "debian"
		case strings.HasPrefix(v, "ubuntu"):
			return "ubuntu"
		case strings.HasPrefix(v, "rhel"), strings.HasPrefix(v, "redhat"), strings.HasPrefix(v, "centos"):
			return "redhat"
		case strings.HasPrefix(v, "rocky"):
			return "rocky"
		case strings.HasPrefix(v, "almalinux"), strings.HasPrefix(v, "alma"):
			return "almalinux"
		case strings.HasPrefix(v, "amzn"), strings.HasPrefix(v, "amazon"):
			return "amazon"
		case strings.HasPrefix(v, "sles"), strings.HasPrefix(v, "suse"), strings.HasPrefix(v, "opensuse"):
			return "suse"
		case strings.HasPrefix(v, "fedora"):
			return "fedora"
		case v == "arch", strings.HasPrefix(v, "archlinux"), strings.HasPrefix(v, "cachyos"),
			strings.HasPrefix(v, "manjaro"), strings.HasPrefix(v, "endeavouros"):
			return "arch"
		}
	}

	return ""
}

var apkRevision = regexp.MustCompile(`-r[0-9]+$`)

// UpstreamVersion strips what a distribution adds to the upstream version: the
// epoch, the Debian or RPM revision, Alpine's -rN, and repack markers such as
// +dfsg. "+really" names the version actually shipped, so 5.6.1+really5.4.5
// is 5.4.5.
func UpstreamVersion(distro, v string) string {
	if i := strings.IndexByte(v, ':'); i > 0 && strings.Trim(v[:i], "0123456789") == "" {
		v = v[i+1:]
	}
	switch distro {
	case "alpine", "wolfi":
		v = apkRevision.ReplaceAllString(v, "")
	case "debian", "ubuntu", "redhat", "rocky", "almalinux", "amazon", "suse", "fedora", "arch":
		if i := strings.LastIndexByte(v, '-'); i > 0 {
			v = v[:i]
		}
	default:
		return v
	}
	if _, after, ok := strings.Cut(v, "+really"); ok {
		v = after
	}
	for _, marker := range []string{"+dfsg", "+ds", "~"} {
		if i := strings.Index(v, marker); i > 0 {
			v = v[:i]
		}
	}

	return v
}

// MatchOSPackage matches a package a distribution ships. The distribution's
// advisories decide where they speak: every CVE they report affected is
// kept, and an upstream CVE they mention for this package without reporting
// this version affected (fixed or not affected there) is dropped. An upstream
// CVE the distribution does not mention at all is kept, matched on the
// upstream version, so thin distribution data never hides a flaw.
//
// distro is DistroEcosystem's answer; empty falls back to MatchDependency.
// source is the source package (DistroSource): libc6 is built from glibc,
// distribution advisories often name the source, and upstream advisories
// always name the project, so the upstream pass uses it when known.
func MatchOSPackage(ctx context.Context, q Querier, dep Dependency, distro, source string) ([]Match, error) {
	if distro == "" {
		return MatchDependency(ctx, q, dep)
	}
	names := []string{dep.Name}
	if source != "" && !strings.EqualFold(source, dep.Name) {
		names = append(names, source)
	}

	rpmRel := rpmRelease(distro, dep.Release, dep.Version)
	have := map[string]bool{}
	skipped := map[string][]string{} // by package name
	var out []Match
	for _, name := range names {
		distroDep := dep
		distroDep.Name = name
		distroDep.Ecosystem = distro
		reported, err := MatchDependency(ctx, q, distroDep)
		if err != nil {
			return nil, err
		}
		for _, m := range reported {
			// A distribution row that says only "every version" carries no
			// version information; it neither reports this build affected nor
			// speaks for it (cve.org files such rows under distribution names).
			if strings.Contains(m.Method, "wildcard") {
				continue
			}
			// A distribution fixes each release branch separately: "< 3.3.3-r0"
			// is the fix on the branch that ships OpenSSL 3.3 and says nothing
			// about 3.1.8 on an older release. Not for rows that are
			// already one stream (singleStream, ownStream).
			if !singleStream(distro) && !ownStream(dep.Release, dep.Version, m) && !sameBranch(distro, dep.Version, m.VulnerableRange) {
				ranges := slices.DeleteFunc(slices.Clone(m.ranges), func(r factRange) bool {
					return otherRPMRelease(rpmRel, r.lower, r.lt, r.lte)
				})
				onBranch, rng := branchRange(distro, dep.Version, ranges)
				if !onBranch {
					skipped[name] = append(skipped[name], m.CveID)
				}
				if rng == "" {
					continue
				}
				m.VulnerableRange = rng
			}
			if !have[m.CveID] {
				have[m.CveID] = true
				out = append(out, m)
			}
		}
	}

	upDep := dep
	upDep.Name = names[len(names)-1]
	upDep.Ecosystem = ""
	upDep.NativeOnly = true
	upDep.Version = UpstreamVersion(distro, dep.Version)
	upstream, err := MatchDependency(ctx, q, upDep)
	if err != nil {
		return nil, err
	}
	var candidates []string
	for _, m := range upstream {
		if !have[m.CveID] {
			candidates = append(candidates, m.CveID)
		}
	}
	mentioned, err := distroMentions(ctx, q, names, distro, dep.Release, rpmRel, candidates, skipped)
	if err != nil {
		return nil, fmt.Errorf("distribution advisories for %s: %w", dep.Key, err)
	}
	for _, m := range upstream {
		if !have[m.CveID] && !mentioned[m.CveID] {
			have[m.CveID] = true
			m.Method = appendMethod(m.Method, "upstream:distro-silent")
			out = append(out, m)
		}
	}

	return dropUpdateNotices(ctx, q, out)
}

// updateNotice matches the ids of bug fix and enhancement notices of the RHEL
// family (RHBA-2024:1, RLEA-2024:2). Security advisories are RHSA, RLSA, ALSA.
var updateNotice = regexp.MustCompile(`^(RH|RL|AL)(BA|EA)-`)

// dropUpdateNotices leaves out the notices that name no CVE, as an alias or in
// their text: they announce a new build, not a vulnerability.
func dropUpdateNotices(ctx context.Context, q Querier, found []Match) ([]Match, error) {
	var ids []string
	for _, m := range found {
		if updateNotice.MatchString(m.CveID) {
			ids = append(ids, m.CveID)
		}
	}
	if len(ids) == 0 {
		return found, nil
	}
	rows, err := q.Query(ctx, `
		SELECT "primaryCveId" FROM "CVEAlias" WHERE "primaryCveId" = ANY($1::text[]) AND "aliasCveId" LIKE 'CVE-%'
		UNION SELECT "aliasCveId" FROM "CVEAlias" WHERE "aliasCveId" = ANY($1::text[]) AND "primaryCveId" LIKE 'CVE-%'
		UNION SELECT "cveId" FROM "CVEDescription" WHERE "cveId" = ANY($1::text[]) AND value ~ 'CVE-[0-9]{4}-[0-9]{4}'`, ids)
	if err != nil {
		return nil, fmt.Errorf("CVEs of update notices: %w", err)
	}
	defer rows.Close()
	security := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		security[id] = true
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return slices.DeleteFunc(found, func(m Match) bool {
		return updateNotice.MatchString(m.CveID) && !security[m.CveID]
	}), nil
}

// releaseClause keeps a row that names release $n, or one that names no
// release when release $n has no row of its own for the package and CVE.
// OSV tags a distribution row with its release (Debian:12, Alpine:v3.18,
// Ubuntu:22.04:LTS), and a fix on Debian 13 at 1.34+dfsg-1.3 says nothing
// about Debian 12's 1.34+dfsg-1.2+deb12u1; read across releases it flagged a
// version Debian 12 had fixed. An untagged row is one branch's fix too:
// cve.org's "alpine busybox < 1.36.1-r25" is Alpine 3.21's, while
// ALPINE-CVE-2023-42366 fixes Alpine 3.18 at 1.36.1-r6. The release's own
// rows are found under the CVE id or the distribution's (ALPINE-CVE-...).
// $1 is the package name. The ids that have a row for the release are read once: a kernel CVE has some
// 270 rows, and looking for one of the release in each of 7,000 CVEs read a gigabyte.
func releaseClause(alias string, n int) string {
	return fmt.Sprintf(`(LOWER(%[1]s."vendor") = $%[2]d OR LOWER(%[1]s."vendor") LIKE $%[2]d || ':%%'
		OR (POSITION(':' IN COALESCE(%[1]s."vendor", '')) = 0
		    AND %[1]s."cveId" NOT IN (
		      SELECT unnest(ARRAY[rr."cveId", CASE WHEN starts_with(rr."cveId", UPPER(split_part($%[2]d, ':', 1)) || '-')
		          THEN substr(rr."cveId", length(split_part($%[2]d, ':', 1)) + 2) ELSE rr."cveId" END])
		      FROM "CVEAffected" rr
		      WHERE (LOWER(rr."vendor") = $%[2]d OR LOWER(rr."vendor") LIKE $%[2]d || ':%%')
		        AND %[3]s)))`, alias, n, distroNameExpr("rr"))
}

var debianCodenames = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

// DistroRelease is the release a distribution purl names, as OSV writes it in
// a row's vendor ("debian:12", "ubuntu:22.04", "alpine:v3.18",
// "almalinux:9"), or "" when
// the purl names none or the distribution is not one OSV tags by release.
func DistroRelease(purl string) string {
	_, query, ok := strings.Cut(purl, "?")
	if !ok {
		return ""
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return ""
	}
	d := strings.ToLower(strings.TrimSpace(q.Get("distro")))
	if d == "" {
		// Docker names the release in two qualifiers: os_name=debian&os_version=12.
		if v := strings.TrimSpace(q.Get("os_version")); v != "" {
			d = strings.ToLower(strings.TrimSpace(q.Get("os_name"))) + "-" + v
		}
	}
	switch DistroEcosystem(purl) {
	case "debian":
		v := strings.TrimLeft(strings.TrimPrefix(d, "debian"), "-_ ")
		if c, ok := debianCodenames[v]; ok {
			v = c
		}
		v, _, _ = strings.Cut(v, ".")
		if v == "" || strings.Trim(v, "0123456789") != "" {
			return ""
		}
		return "debian:" + v
	case "ubuntu":
		v := strings.TrimLeft(strings.TrimPrefix(d, "ubuntu"), "-_ ")
		if parts := strings.SplitN(v, ".", 3); len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return "ubuntu:" + parts[0] + "." + parts[1]
		}
	case "alpine":
		v := strings.TrimLeft(strings.TrimPrefix(d, "alpine"), "-_ v")
		if parts := strings.SplitN(v, ".", 3); len(parts) >= 2 && parts[0] != "" && parts[1] != "" {
			return "alpine:v" + parts[0] + "." + parts[1]
		}
	case "amazon":
		// amazon-2023, amzn-2023, amzn2023, amazonlinux-2: the release line
		// ("2023", "2") the Amazon Linux rows are tagged with.
		v := d
		for _, p := range []string{"amazonlinux", "amazon", "amzn"} {
			if rest, ok := strings.CutPrefix(v, p); ok {
				v = rest
				break
			}
		}
		v, _, _ = strings.Cut(strings.TrimLeft(v, "-_ "), ".")
		if v != "" && strings.Trim(v, "0123456789") == "" {
			return "amazon:" + v
		}
	case "rocky":
		if v := rpmMajor(d); v != "" {
			return "rocky linux:" + v
		}
	case "almalinux":
		if v := rpmMajor(d); v != "" {
			return "almalinux:" + v
		}
	case "redhat":
		if v := rpmMajor(d); v != "" {
			return "red hat:enterprise_linux:" + v
		}
	}

	return ""
}

// rpmTag finds the release that an rpm build names in its version: el9 in
// 1.4.11-1.el9_8, el8 in 1.3-8.module+el8.10.0, fc41 in 8.6.0-3.fc41. A module
// build ends in a commit (+fc96bc48), so "fc" counts after a dot only. SUSE is
// left out: 150300 names the service pack a package was last built for, and
// later ones ship that same build. Amazon tags all its rows (DistroRelease).
var rpmTag = regexp.MustCompile(`(?:[._+]el|\.fc)[0-9]+`)

// rpmRelease is the major release a package of the RHEL family or Fedora is
// installed on, as its builds name it ("el9", "fc41"): the one its purl names,
// else the one in its version. Most rows of Rocky Linux name no release in the
// vendor, only in the version that has the fix. "" for anything else.
func rpmRelease(ecosystem, release, version string) string {
	switch ecosystem {
	case "redhat", "rocky", "almalinux":
		if i := strings.LastIndexByte(release, ':'); i >= 0 {
			return "el" + release[i+1:]
		}
	case "fedora":
	default:
		return ""
	}

	return strings.TrimLeft(rpmTag.FindString(version), "._+")
}

// otherRPMRelease reports a range whose bounds name a release, but not the
// installed one. A fix in 1.4.11-1.el10_2.1 for Rocky Linux 10 says nothing
// about 1.4.11-1.el9_8.
func otherRPMRelease(installed string, bounds ...string) bool {
	if installed == "" {
		return false
	}
	other := false
	for _, b := range bounds {
		for _, tag := range rpmTag.FindAllString(b, -1) {
			if strings.TrimLeft(tag, "._+") == installed {
				return false
			}
			other = true
		}
	}

	return other
}

// plainBuild is a build of the distribution itself (.el9_8), not of a module
// stream (.module+el8.10.0) or of a product on top of it (.el9ocp).
var plainBuild = regexp.MustCompile(`\.(?:el|fc)[0-9]+(?:[^0-9a-z]|$)`)

// ownStream reports whether a row is about the installed release, whose
// builds then are one stream: it is tagged with it, or its fix is a plain build
// like the installed one (rows of other releases are gone by then). AlmaLinux 9 moved openssl from 3.0 to 3.5, and
// 3.0.7-6.el9_2 is below the fix at 3.5.5-1.el9_7. A dnf module ships several
// streams side by side in one release (nodejs 20 and 22), so a modular build
// keeps the branch check.
func ownStream(release, installed string, m Match) bool {
	if b := rangeBound.FindAllStringSubmatch(m.VulnerableRange, -1); len(b) > 0 &&
		plainBuild.MatchString(installed) && plainBuild.MatchString(b[len(b)-1][1]) {
		return true
	}

	return m.tagged && release != "" &&
		!strings.Contains(installed, ".module") && !strings.Contains(m.VulnerableRange, ".module")
}

// rpmMajor is the major release at the end of a distro qualifier: 9 of
// "rocky-9.4", "rhel-9" and "almalinux9", or "" when it ends in none.
func rpmMajor(distro string) string {
	m := rpmMajorRe.FindStringSubmatch(distro)
	if m == nil {
		return ""
	}

	return m[1]
}

var rpmMajorRe = regexp.MustCompile(`^[^0-9]*([0-9]+)(?:\.[0-9]+)*$`)

// singleStream reports whether a distribution's advisory rows already say
// which build they fix, so that an installed version on another upstream
// branch than the fix is still judged by version. Arch is rolling: one stream,
// and 3.2.1 is below the fix at 3.3.0. Amazon Linux rows are tagged with their
// release (DistroRelease) and each release is one linear stream of builds that
// moves between upstream branches (curl 8.0.1 to 8.5.0 to 8.11.1). sameBranch
// is for the untagged rows of distributions that backport on a fixed branch.
func singleStream(distro string) bool {
	return distro == "arch" || distro == "amazon"
}

// EpochVersion is the version to match an rpm package of Amazon Linux, the RHEL
// family or SUSE by. The sensor writes an rpm's version as version-release and
// carries a non-zero epoch in the purl's epoch qualifier, while advisory rows
// hold the full epoch:version-release: openssl-libs 3.0.8-1 with epoch 1 is
// 1:3.0.8-1, and without the epoch it would read as epoch 0, below every fix.
// Anything else, and a version that already names its epoch, comes back
// unchanged. installedFor reads the rows that leave the epoch out.
func EpochVersion(purl, version string) string {
	d := DistroEcosystem(purl)
	if d != "amazon" && !rpmRowsMayOmitEpoch(d) || version == "" {
		return version
	}
	if i := strings.IndexByte(version, ':'); i > 0 && strings.Trim(version[:i], "0123456789") == "" {
		return version
	}
	_, query, ok := strings.Cut(purl, "?")
	if !ok {
		return version
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return version
	}
	e := strings.TrimSpace(q.Get("epoch"))
	if e == "" || e == "0" || strings.Trim(e, "0123456789") != "" {
		return version
	}

	return e + ":" + version
}

// rpmRowsMayOmitEpoch names the distributions whose rows come from more than one
// feed, some with the epoch (1:3.0.7-28.el9_4) and some without (3.0.7-28.el9).
func rpmRowsMayOmitEpoch(distro string) bool {
	return distro == "redhat" || distro == "rocky" || distro == "almalinux" || distro == "suse"
}

var rpmEpoch = regexp.MustCompile(`^[0-9]+:`)

// installedFor is the installed version to judge one row by. A row that writes no
// epoch means the package's own, so the installed epoch is left out as well;
// rpm itself would read the row as epoch 0.
func installedFor(eco, installed string, r affRow) string {
	if !rpmRowsMayOmitEpoch(eco) || rpmEpoch.MatchString(r.version) || rpmEpoch.MatchString(r.lessThan) || rpmEpoch.MatchString(r.lessThanOrEqual) {
		return installed
	}

	return rpmEpoch.ReplaceAllString(installed, "")
}

// DistroSource is the source package a distribution purl names in its
// upstream qualifier (pkg:deb/debian/libc6@...?upstream=glibc), or "".
func DistroSource(purl string) string {
	_, query, ok := strings.Cut(purl, "?")
	if !ok {
		return ""
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		return ""
	}

	return strings.TrimSpace(q.Get("upstream"))
}

// distroMentions returns which of the CVEs the distribution has any advisory
// row for, under any of the package's names. skipped names, by package name, the
// advisories without a row on the installed branch: they do not count as an answer.
func distroMentions(ctx context.Context, q Querier, names []string, distro, release, rpmRel string, cves []string, skipped map[string][]string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, name := range names {
		got, err := distroMentionsFor(ctx, q, name, distro, release, rpmRel, cves, append([]string{}, skipped[name]...)) // never NULL in SQL
		if err != nil {
			return nil, err
		}
		for id := range got {
			out[id] = true
		}
	}

	return out, nil
}

func distroMentionsFor(ctx context.Context, q Querier, name, distro, release, rpmRel string, cves, skipped []string) (map[string]bool, error) {
	out := map[string]bool{}
	if len(cves) == 0 || name == "" {
		return out, nil
	}
	outer, _, ecoArgs := versionRangeEcoClauses(distro)
	if rel := strings.TrimSpace(release); rel != "" {
		outer = fmt.Sprintf(`(%s) AND %s`, outer, releaseClause("a", len(ecoArgs)+2))
		ecoArgs = append(ecoArgs, strings.ToLower(rel))
	}
	args := append([]any{name}, ecoArgs...)
	args = append(args, cves, strings.ToUpper(distro)+"-", skipped)
	n := len(args)
	// The fix of another release does not speak for this one, as releaseClause
	// has it for the rows that name their release in the vendor.
	ownRelease := "TRUE"
	if rpmRel != "" {
		ownRelease = fmt.Sprintf(`(%[1]s !~ $%[2]d OR %[1]s ~ $%[3]d)`,
			`CONCAT_WS(' ', v.version, v."lessThan", v."lessThanOrEqual")`, n+1, n+2)
		args = append(args, rpmTag.String(), `[._+]`+rpmRel+`([^0-9]|$)`)
	}
	// A distribution's row can sit under an alias of the CVE: OSV files
	// Debian's verdict on CVE-2023-39804 as DEBIAN-CVE-2023-39804. Looking for
	// the bare id only read Debian as silent and reported a CVE its
	// 1.34+dfsg-1.2+deb12u1 fix closed. One alias hop, plus the
	// distribution's own id for any CVE that hop reaches
	// (ANCHORE-2023-39804 aliases CVE-2023-39804, not the Debian record); a
	// second general hop would pass through advisories such as DSA-5673-1
	// that alias many CVEs and tie unrelated ones together.
	rows, err := q.Query(ctx, fmt.Sprintf(`
		WITH hop AS (
		  SELECT c AS cve, c AS id FROM unnest($%[3]d::text[]) c
		  UNION SELECT al."primaryCveId", al."aliasCveId" FROM "CVEAlias" al WHERE al."primaryCveId" = ANY($%[3]d::text[])
		  UNION SELECT al."aliasCveId", al."primaryCveId" FROM "CVEAlias" al WHERE al."aliasCveId" = ANY($%[3]d::text[])
		), ids AS (
		  SELECT cve, id FROM hop
		  UNION SELECT cve, $%[4]d || id FROM hop WHERE id LIKE 'CVE-%%'
		)
		SELECT DISTINCT ids.cve FROM ids JOIN "CVEAffected" a ON a."cveId" = ids.id
		WHERE %[1]s AND (%[2]s) AND a."cveId" <> ALL($%[5]d::text[])
		  AND EXISTS (SELECT 1 FROM "CVEAffectedVersion" v WHERE v."affectedId" = a.uuid AND %[6]s
		      AND (COALESCE(v."lessThan", '') <> '' OR COALESCE(v."lessThanOrEqual", '') <> ''
		           OR COALESCE(v.version, '') NOT IN ('', '*', '0', 'n/a')))`,
		nameMatchExpr("a", false), outer, n-2, n-1, n, ownRelease), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			out[id] = true
		}
	}

	return out, rows.Err()
}

var rangeBound = regexp.MustCompile(`<=?\s*([^\s,<>=]+)`)

// sameBranch reports whether a range's upper bound is on the installed
// version's upstream branch (major.minor). A range with no upper bound, or a
// version with no minor, is taken as on the branch.
func sameBranch(distro, installed, vulnerableRange string) bool {
	m := rangeBound.FindAllStringSubmatch(vulnerableRange, -1)
	if len(m) == 0 {
		return true
	}
	have := branchOf(UpstreamVersion(distro, installed))
	bound := branchOf(UpstreamVersion(distro, m[len(m)-1][1]))
	if have == "" || bound == "" {
		return true
	}

	return have == bound
}

// branchRange looks for the installed version's branch in all the ranges an
// advisory states for the package: Alpine fixed curl's CVE-2021-22925 at
// 7.67.0-r5 on one release and at 7.78.0-r0 on another. The range on the branch
// decides, and rng is that range when the installed version is in it.
func branchRange(distro, installed string, ranges []factRange) (onBranch bool, rng string) {
	for _, r := range ranges {
		s := buildRangeString(&r.lower, &r.lt, &r.lte)
		if !sameBranch(distro, installed, s) {
			continue
		}
		onBranch = true
		have := installedFor(distro, installed, affRow{version: r.lower, lessThan: r.lt, lessThanOrEqual: r.lte})
		if rangesContain([]factRange{r}, have, distro) {
			return true, s
		}
	}

	return onBranch, ""
}

func branchOf(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	minor := parts[1]
	if i := strings.IndexFunc(minor, func(r rune) bool { return r < '0' || r > '9' }); i >= 0 {
		minor = minor[:i]
	}

	return parts[0] + "." + minor
}
