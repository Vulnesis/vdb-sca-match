package version

import (
	"sort"
	"time"
)

// ScanState is what the malware scan of a release established. The caller removes a
// release whose scan found malware; it is never a candidate.
type ScanState int

const (
	// ScanUnfinished: no scan on record, or a scan that could not read all of the package.
	ScanUnfinished ScanState = iota
	// ScanComplete: scanned whole, with something noted that is not malware.
	ScanComplete
	// ScanClean: scanned whole, nothing found.
	ScanClean
)

// HoldFor is the longest a new release waits for its scan, from when it was discovered.
// The limit does not depend on the scanner: when that is behind or down, it still ends.
const HoldFor = 24 * time.Hour

// holdEcosystems are the registries where a new release is held until its scan is
// complete: those where at least 90% of the new releases are scanned completely. In any
// other, most releases would only wait out HoldFor. This is the one place to change it.
var holdEcosystems = map[string]bool{
	"npm":   true,
	"pypi":  true,
	"cargo": true, "crates.io": true,
	"nuget": true,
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

// HeldUntil reports whether c waits for its scan at now, and until when at most. A
// release whose discovery time is unknown is not held, and neither is one published
// longer ago than HoldFor: it is new to us, not new.
func HeldUntil(ecosystem string, c Candidate, now time.Time) (time.Time, bool) {
	if c.Scan != ScanUnfinished || c.DiscoveredAtMs == nil || !HoldsNewReleases(ecosystem) {
		return time.Time{}, false
	}
	if c.PublishedAtMs != nil && now.Sub(time.UnixMilli(*c.PublishedAtMs)) >= HoldFor {
		return time.Time{}, false
	}
	found := time.UnixMilli(*c.DiscoveredAtMs).UTC()
	until := found.Add(HoldFor)
	// A time in the future is a wrong clock, and must not hold a release for longer.
	return until, !found.After(now) && now.Before(until)
}

// releaseHeld splits the entries in those that may be picked and those that are held.
func releaseHeld(ecosystem, scheme string, all []entry, now time.Time) (free []entry, held []Held) {
	for _, e := range all {
		if until, wait := HeldUntil(ecosystem, e.Candidate, now); wait {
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
// so that a scan of an old release never moves the pick to another one.
func pickSafest(scheme string, entries []entry, highest string, orderable bool) string {
	line, ok := numericCore(highest)
	if !orderable || !ok {
		return highest
	}
	var scanned []entry
	for _, e := range entries {
		if e.Scan != ScanClean {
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

// explainHeld gives a pick that is empty only because of the hold its reason; open is
// what the picks would be without it.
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
		if p.empty && p.open {
			out.Reasons[p.name] = ReasonScanPending
		}
	}
}

// offered are the candidates that are not held now.
func offered(ecosystem, scheme string, candidates []Candidate) []entry {
	free, _ := releaseHeld(ecosystem, scheme, analyse(scheme, candidates), time.Now())
	return free
}

// stableUnderHold is the Stable pick, given the one the hold leaves and the one there would
// be without it. An unfinished scan alone never moves anybody down: a held version that
// already runs stays Stable, and a fix that is held leaves Stable empty (scan-pending)
// rather than naming a release below the running one.
func stableUnderHold(scheme, running, left, open string) string {
	if running == "" || open == "" || left == open || higher(scheme, running, open) {
		return left
	}
	if !higher(scheme, open, running) {
		return open
	}
	if left != "" && higher(scheme, running, left) {
		return ""
	}
	return left
}
