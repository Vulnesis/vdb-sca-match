package match

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
)

// numbered is a version that begins with numbers and has nothing after them but a revision, a
// pre-release or a build. Such versions have the order of their first three numbers in every
// distribution and in semver, which reads no more than three. An epoch, a "v" (rpm puts it
// before the numbers), a letter in the numbers, a wildcard, a list or a commit is not of this form.
// Neither is a digit right after "+" or "~", which rpm reads as the next number (2.0+2019 is after
// 2.0.1), nor a zero before a number, which apk orders as text (1.02 is before 1.1).
const (
	number   = `(?:0|[1-9][0-9]{0,17})`
	numbered = `(?:[.]` + number + `){0,2})(?:[.]` + number + `)*(?:(?:-[0-9A-Za-z]|[~+][A-Za-z])[-0-9A-Za-z.+~_]*)?$`
)

var numberedVersion = regexp.MustCompile("^(" + number + numbered)

// numbersOf returns the first three numbers of a version without the zeros at the end, "6.1" for
// 6.1.0-3, or "" for another form.
func numbersOf(version string) string {
	m := numberedVersion.FindStringSubmatch(version)
	if m == nil {
		return ""
	}
	parts := strings.Split(m[1], ".")
	for len(parts) > 1 && parts[len(parts)-1] == "0" {
		parts = parts[:len(parts)-1]
	}
	return strings.Join(parts, ".")
}

// numbersSQL is numbersOf in SQL, as an array that compares as numbers. It is NULL for another form.
func numbersSQL(version string) string {
	return `string_to_array(regexp_replace((regexp_match(` + version + `, '^(` + number + numbered + `'))[1], '([.]0+)+$', ''), '.')::numeric[]`
}

// otherVersionSQL is true for a row that lists one version, and that is not the one whose numbers are
// $n. Debian lists each affected version in a row of its own, a million for linux, so they are
// compared as text.
func otherVersionSQL(row string, n int) string {
	return fmt.Sprintf(`COALESCE(NOT starts_with(%[1]s.version, $%[2]d::text) AND %[1]s.version ~ '^(?:[1-9][0-9]{0,17}`+numbered+`', false)`, row, n)
}

// canHoldSQL is false for an affected row that certainly does not hold the version whose numbers are
// $n: every part of the row is read, and it ends before the version, starts after it or names another
// one. A row with a part that is not read can hold it, and can leave the answer open. Only the numbers
// are compared, so a row that ends or starts at the same numbers can hold it, too.
func canHoldSQL(row string, n int) string {
	installed := fmt.Sprintf("string_to_array($%d::text, '.')::numeric[]", n)
	start := numbersSQL(row + ".version")
	below, upTo := `COALESCE(`+row+`."lessThan", '')`, `COALESCE(`+row+`."lessThanOrEqual", '')`
	end := numbersSQL(`(` + below + ` || ` + upTo + `)`)
	return `COALESCE(CASE
		WHEN COALESCE(` + row + `.changes, '') <> '' OR LOWER(` + row + `."versionType") = 'git' OR (` + below + ` <> '' AND ` + upTo + ` <> '') THEN true
		WHEN ` + below + ` || ` + upTo + ` = '' THEN NOT ` + otherVersionSQL(row, n) + `
		WHEN COALESCE(` + row + `.version, '') = '' THEN ` + end + ` >= ` + installed + `
		ELSE ` + end + ` >= ` + installed + ` AND ` + start + ` <= ` + installed + ` OR ` + end + ` IS NULL OR ` + start + ` IS NULL END, true)`
}

// ownRecords reads a distribution's own records for a package without a limit: those that can hold the
// installed version, and with them every record of the same vulnerability, because a finer range in one
// record decides about another (applyWildcardSuppression, applyFinerBranchRanges). The rest is not
// read. All of its rows end before the version or start after it, so it can neither match nor speak
// about a record that does.
func ownRecords(ctx context.Context, q Querier, version, name, eco string, args []any) (pgx.Rows, error) {
	const affected = `FROM "CVEAffectedVersion" v WHERE v."affectedId" = a.uuid
		AND (LOWER(TRIM(v.status)) = 'affected' OR COALESCE(v.changes, '') <> '') AND v."isValidVersion" IS DISTINCT FROM false`
	can := "true"
	numbers := numbersOf(version)
	if numbers != "" {
		can = `(NOT EXISTS (SELECT 1 ` + affected + `) OR EXISTS (SELECT 1 ` + affected + ` AND ` + canHoldSQL("v", len(args)+1) + `))`
		args = append(args[:len(args):len(args)], numbers)
	}
	rows, err := q.Query(ctx, `SELECT a."cveId", a.uuid, `+can+` FROM "CVEAffected" a WHERE `+name+` AND (`+eco+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	uuids := map[string][]string{}
	hits := map[string]bool{}
	for rows.Next() {
		var id, uuid string
		var hit bool
		if err := rows.Scan(&id, &uuid, &hit); err != nil {
			return nil, err
		}
		uuids[id] = append(uuids[id], uuid)
		hits[id] = hits[id] || hit
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(uuids))
	for id := range uuids {
		ids = append(ids, id)
	}
	groupOf, _, err := resolveAliasGroups(ctx, q, ids)
	if err != nil {
		return nil, fmt.Errorf("aliases of the distribution's records: %w", err)
	}
	groups := map[string]bool{}
	for id, hit := range hits {
		if hit {
			groups[groupOf[id]] = true
		}
	}
	read := []string{}
	for id, u := range uuids {
		if groups[groupOf[id]] {
			read = append(read, u...)
		}
	}

	// Of the other versions that a record lists, one says the same as all of them.
	versions, readArgs := `"CVEAffectedVersion" v ON v."affectedId" = a.uuid`, []any{read}
	if numbers != "" {
		listed := `(LOWER(TRIM(v.status)) = 'affected' AND COALESCE(v."lessThan", '') = '' AND COALESCE(v."lessThanOrEqual", '') = '' AND COALESCE(v.changes, '') = ''
		    AND LOWER(COALESCE(v."versionType", '')) <> 'git' AND v."isValidVersion" IS DISTINCT FROM false AND ` + otherVersionSQL("v", 2) + `)`
		versions = `LATERAL (
		    SELECT v.status, v."versionType", v.version, v."lessThan", v."lessThanOrEqual", v."isValidVersion", v.changes FROM "CVEAffectedVersion" v WHERE v."affectedId" = a.uuid AND ` + listed + ` IS NOT TRUE
		    UNION ALL
		    (SELECT v.status, v."versionType", v.version, v."lessThan", v."lessThanOrEqual", v."isValidVersion", v.changes FROM "CVEAffectedVersion" v WHERE v."affectedId" = a.uuid AND ` + listed + ` LIMIT 1)
		) v ON true`
		readArgs = append(readArgs, numbers)
	}
	return q.Query(ctx, `
		SELECT a."cveId", a.uuid, a.source, v.status, v."versionType",
		       v.version, v."lessThan", v."lessThanOrEqual", v."isValidVersion", v.changes, COALESCE(a."vendor", ''), ''
		FROM "CVEAffected" a
		JOIN "CVEMetadata" cm ON cm."cveId" = a."cveId" AND cm.source = a.source
		JOIN `+versions+`
		WHERE a.uuid = ANY($1::text[])
		  AND UPPER(COALESCE(cm.state, 'PUBLISHED')) NOT IN ('REJECTED', 'WITHDRAWN')
		  AND `+notWithdrawnSQL(`a."cveId"`)+`
		ORDER BY a."cveId", a.uuid`, readArgs...)
}
