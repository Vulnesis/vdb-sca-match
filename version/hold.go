package version

import (
	"sort"
	"time"
)

// ScanState is what the malware scan of a release established. A release
// whose scan found malware is marked Malware instead.
type ScanState int

const (
	// ScanNotTold: the caller says nothing about scans. Such a release is never held.
	ScanNotTold ScanState = iota
	// ScanUnfinished: no scan on record, or a scan that could not read all of the package.
	ScanUnfinished
	// ScanComplete: scanned whole, with something noted that is not malware.
	ScanComplete
	// ScanClean: scanned whole, nothing found.
	ScanClean
)

// HoldFor is the longest a new release waits for its scan, from when it was discovered.
// The limit does not depend on the scanner: when that is behind or down, it still ends.
const HoldFor = 24 * time.Hour

// holdEcosystems are the registries where a new release is held until its scan is complete. A
// registry is listed once 90% of its releases are scanned within HoldFor of their publication.
var holdEcosystems = map[string]bool{}

// HoldReleasesOf holds the new releases of these registries instead, until restore is called. It
// is for tests: it is not safe while picks are made.
func HoldReleasesOf(ecosystems ...string) (restore func()) {
	before := holdEcosystems
	holdEcosystems = map[string]bool{}
	for _, e := range ecosystems {
		holdEcosystems[NormalizeEcosystem(e)] = true
	}

	return func() { holdEcosystems = before }
}

// HoldsNewReleases reports whether new releases of the ecosystem are held.
func HoldsNewReleases(ecosystem string) bool {
	return holdEcosystems[NormalizeEcosystem(ecosystem)]
}

// ReasonScanPending is the reason of a held release, and of a pick that is empty because
// every release it could name is held.
const ReasonScanPending = "scan-pending"

// Held is a release left out of the picks until its scan is complete.
type Held struct {
	Version string
	Reason  string
	// Until is when it is offered at the latest, scanned or not.
	Until time.Time
}

// HeldUntil reports whether c waits for its scan at now, and until when at most: HoldFor
// after it was published or after we discovered it, whichever is earlier. A time that is
// unknown or lies in the future (a wrong clock) does not count, and without any the release
// is not held.
func HeldUntil(ecosystem string, c Candidate, now time.Time) (time.Time, bool) {
	if c.Scan != ScanUnfinished || !HoldsNewReleases(ecosystem) {
		return time.Time{}, false
	}
	var until time.Time
	for _, ms := range []*int64{c.PublishedAtMs, c.DiscoveredAtMs} {
		if ms == nil {
			continue
		}
		at := time.UnixMilli(*ms).UTC()
		if end := at.Add(HoldFor); !at.After(now) && (until.IsZero() || end.Before(until)) {
			until = end
		}
	}
	return until, now.Before(until)
}

// releaseHeld splits the entries in those that may be picked and those that are held. The
// running version is never held, also when it is vulnerable: it is installed already, and
// nobody is helped by an answer that hides it.
func releaseHeld(ecosystem, scheme, running string, all []entry, now time.Time) (free []entry, held []Held) {
	for _, e := range all {
		if until, wait := HeldUntil(ecosystem, e.Candidate, now); wait && !sameVersion(scheme, e.Version, running) {
			held = append(held, Held{Version: e.Version, Reason: ReasonScanPending, Until: until})
			continue
		}
		free = append(free, e)
	}
	sort.SliceStable(held, func(i, j int) bool { return higher(scheme, held[i].Version, held[j].Version) })
	return free, held
}

// pickSafest is the highest stable release with a complete, clean scan on the release line
// (major.minor) of highest, or highest itself when the line has none. It stays on the line
// so that a scan of an old release never moves the pick to another one. Nor does it go below
// a running version against which nothing is known but that its scan is missing.
func pickSafest(scheme, running string, entries []entry, highest string, orderable bool) string {
	line, ok := numericCore(highest)
	if !orderable || !ok {
		return highest
	}
	floor := ""
	for _, e := range entries {
		if e.Scan == ScanUnfinished && sameVersion(scheme, e.Version, running) {
			floor = e.Version
		}
	}
	var scanned []entry
	for _, e := range entries {
		if e.Scan != ScanClean || (floor != "" && higher(scheme, floor, e.Version)) {
			continue
		}
		if core, ok := numericCore(e.Version); ok && core[0] == line[0] && core[1] == line[1] {
			scanned = append(scanned, e)
		}
	}
	if v := pickHighest(scheme, scanned, orderable); v != "" {
		return v
	}
	return highest
}

// explainHeld gives an empty pick its reason: the hold, or, when it would be empty without
// the hold too, the reason it has then. open is what the picks would be without it.
func explainHeld(out *Picks, open Picks) {
	for _, p := range []struct {
		name  string
		empty bool
		open  bool
	}{
		{"latest", out.Latest == "", open.Latest != ""},
		{"safest", out.Safest == "", open.Safest != ""},
		{"stable", out.Stable == "", open.Stable != ""},
		{"rolling", len(out.Rolling) == 0, len(open.Rolling) > 0},
		{"rollingPrevDay", len(out.RollingPrevDay) == 0, len(open.RollingPrevDay) > 0},
		{"rollingPrevSemver", out.RollingPrevSemver == "", open.RollingPrevSemver != ""},
	} {
		switch why := open.Reasons[p.name]; {
		case !p.empty:
		case p.open:
			out.Reasons[p.name] = ReasonScanPending
		case why != "":
			out.Reasons[p.name] = why
		}
	}
}

// offered are the candidates that are not held now.
func offered(ecosystem, scheme string, candidates []Candidate) []entry {
	free, _ := releaseHeld(ecosystem, scheme, "", analyse(scheme, "", candidates), time.Now())
	return free
}

// stableUnderHold is the Stable pick, given the one the hold leaves and the one there would
// be without it. A hold ends within a day, so it is no reason to name a release below the
// running one, or one of another major version, in place of the fix: Stable is empty then
// (scan-pending). Only a running version that is malware takes what is there.
func stableUnderHold(scheme, running, left, open string, runsMalware bool) string {
	if runsMalware || running == "" || left == "" || open == "" || left == open {
		return left
	}
	if higher(scheme, open, running) && higher(scheme, running, left) {
		return ""
	}
	l, okL := numericCore(left)
	o, okO := numericCore(open)
	if okL && okO && l[0] != o[0] {
		return ""
	}
	return left
}

func sameVersion(scheme, a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	c, ok := CompareScheme(scheme, a, b)
	return a == b || (ok && c == 0)
}
