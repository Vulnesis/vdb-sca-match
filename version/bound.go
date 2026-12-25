package version

import (
	"math/big"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// boundVersion is the version in a bound written as a package URL, and any other bound as it
// is. CVE-2024-41990 ends its range at "pkg:pypi/django@4.2.15".
func boundVersion(bound string) string {
	b := strings.TrimSpace(bound)
	if !strings.HasPrefix(b, "pkg:") {
		return bound
	}
	b, _, _ = strings.Cut(b, "#")
	b, _, _ = strings.Cut(b, "?")
	at := strings.LastIndex(b, "@")
	// "pkg:npm/@scope/name" has no version: the @ of one follows the last slash.
	if at < strings.LastIndex(b, "/") || at < 0 || at == len(b)-1 {
		return bound
	}
	if v, err := url.PathUnescape(b[at+1:]); err == nil {
		return v
	}

	return b[at+1:]
}

// updateOf is a version with an update, a patch, a build or a date behind it.
var updateOf = regexp.MustCompile(`(?i)^v?((?:\d{1,18}\.)*)(\d{1,18})\s+(?:(?:update|patch|hotfix|build|sp|service pack|cu|fp|hf|tcu|interim fix|u)\s?\d+[a-z]?(?:\s(?:hf|patch|hotfix|build)\s?\d+)?|\(\s?\d{4}/\d{1,2}/\d{1,2}\s?\))$`)

// anyOf is a line of versions: "1.x", "8.0.x.x", "2.*".
var anyOf = regexp.MustCompile(`(?i)^v?((?:\d{1,18}\.)*)(\d{1,18})(?:\.[x*]+)+$`)

// LineEnd reads the end of a range that names an update of a version ("3.1 Update 13", "8.0 U2b",
// "7.4.4 build 9403", "2.1.3.0 (2021/12/06)") as the version line behind it: "3.2", "8.1",
// "7.4.5". That version is outside the range, also when the range includes its end: "up to and
// including 24.0.0 Interim Fix 009" is "below 24.0.1". "1.x" is all of 1, so it ends at "2".
// Everything else, such as "4.5.5.2 or later" and lists of versions, is returned as it is, with
// false.
//
// safe_harbour_line_end in the database reads the same ends. Both are tested with the cases of
// testdata/line_ends.json, so change them together.
func LineEnd(end string) (string, bool) {
	m := line(end)
	if m == nil {
		return end, false
	}
	last, _ := new(big.Int).SetString(m[2], 10)

	return m[1] + last.Add(last, big.NewInt(1)).String(), true
}

// LineStart reads the same ends as the version where their line starts: "3.1 Update 13" as "3.1" and
// "8.x" as "8". Use it for a range that is not affected: LineEnd would clear too much.
func LineStart(end string) (string, bool) {
	m := line(end)
	if m == nil {
		return end, false
	}

	return m[1] + m[2], true
}

func line(end string) []string {
	if m := updateOf.FindStringSubmatch(strings.TrimSpace(end)); m != nil {
		return m
	}

	return anyOf.FindStringSubmatch(strings.TrimSpace(end))
}

var signedEnd = regexp.MustCompile(`(?i)^\s*(<=?)\s*(v?\d[^<>=,|]*?)\s*$`)
var signedStart = regexp.MustCompile(`(?i)^\s*>=?\s*(v?\d[^<>=,|\s]*)\s*$`)

// Bounds reads a range whose bounds carry their operator: ">= 4.4.0" up to "<= 4.4.11". The sign says
// whether the end is inside, whichever of the two fields holds it: publishers write "< 18.5" where
// the last affected version belongs. One sign with one version is read, and anything else is
// returned as it is. A start with ">" keeps its own version inside.
func Bounds(start, lessThan, lessThanOrEqual string) (string, string, string) {
	end := lessThan
	if end == "" {
		end = lessThanOrEqual
	}
	if m := signedEnd.FindStringSubmatch(end); m != nil && !Unread(m[2]) {
		if m[1] == "<" {
			lessThan, lessThanOrEqual = m[2], ""
		} else {
			lessThan, lessThanOrEqual = "", m[2]
		}
	}
	if m := signedStart.FindStringSubmatch(start); m != nil && end != "" {
		start = m[1]
	}

	return start, lessThan, lessThanOrEqual
}

// Unread reports the end of a range that names no version, or more than one: "unspecified",
// "4.5.5.2 or later", "21.1*", "7.4.4,7.4.5" and "< 6.0.2, < 5.2.6". Compared as text it could come after
// every number.
func Unread(end string) bool {
	if m := signedEnd.FindStringSubmatch(end); m != nil {
		end = m[2]
	}
	end, _ = LineEnd(strings.TrimSpace(boundVersion(end)))
	return end != "" && end != "*" && (IsSegmentWildcard(end) || strings.ContainsAny(end, " \t\n<>=,|*") || !strings.ContainsAny(end, "0123456789"))
}

// PastList reads an end that is a plain list of versions ("19.4R2-S8, 19.4R3-S10") for a version behind
// every one of them: that version is outside, whichever branch each entry closes. It returns the range's
// two ends with the highest entry in place of the list. For every other version, and for a list with an
// entry that cannot be compared, it returns false, and the end stays unread.
func PastList(ecosystem, versionType, version, lessThan, lessThanOrEqual string) (string, string, bool) {
	list, through := lessThan, false
	if list == "" {
		list, through = lessThanOrEqual, true
	}
	if !strings.Contains(list, ",") {
		return lessThan, lessThanOrEqual, false
	}
	scheme, highest, highestThrough := pickScheme(versionType, ecosystem), "", false
	for entry := range strings.SplitSeq(list, ",") {
		entry, inside := strings.TrimSpace(entry), through
		if entry == "" {
			continue
		}
		if m := signedEnd.FindStringSubmatch(entry); m != nil {
			entry, inside = m[2], m[1] == "<="
		}
		if entry == "*" || Unread(entry) {
			return lessThan, lessThanOrEqual, false
		}
		if line, ok := LineEnd(boundVersion(entry)); ok {
			entry, inside = line, false
		}
		cmp, ok := compareWithScheme(scheme, version, boundVersion(entry))
		if !ok || cmp < 0 || cmp == 0 && inside {
			return lessThan, lessThanOrEqual, false
		}
		if highest != "" {
			if cmp, ok = compareWithScheme(scheme, boundVersion(entry), boundVersion(highest)); !ok {
				return lessThan, lessThanOrEqual, false
			}
		}
		if highest == "" || cmp > 0 || cmp == 0 && inside {
			highest, highestThrough = entry, inside
		}
	}
	if highest == "" {
		return lessThan, lessThanOrEqual, false
	}
	if highestThrough {
		return "", highest, true
	}

	return highest, "", true
}

// NamesNoStart reports the start of a range that names no version: none at all, "*" or "unspecified".
// Compared as text, "unspecified" came after every number, and "unspecified, before 8.13.4" held nothing.
func NamesNoStart(start string) bool {
	return !strings.ContainsAny(boundVersion(start), "0123456789")
}

// startOf is the first version of a lower bound with a wildcard segment: a range from
// "1.2.x" starts at 1.2. Compared as it is, "x" came after every number, so 1.2.7 was
// before it, and a bound with "*" could not be compared, so 1.1.9 was not.
func startOf(bound string) string {
	if !IsSegmentWildcard(bound) {
		return bound
	}
	segments := strings.Split(strings.TrimSpace(bound), ".")
	n := slices.IndexFunc(segments, func(s string) bool { return IsFullWildcard(stripV(s)) })
	if n == 0 {
		return "0"
	}
	return strings.Join(segments[:n], ".")
}
