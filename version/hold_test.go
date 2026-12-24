package version

import (
	"reflect"
	"testing"
	"time"
)

var holdNow = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

func release(v string, scan ScanState, discoveredAgo time.Duration) Candidate {
	c := Candidate{Version: v, Scan: scan}
	if discoveredAgo != 0 {
		at := holdNow.Add(-discoveredAgo).UnixMilli()
		c.DiscoveredAtMs = &at
	}
	return c
}

func TestANewReleaseWaitsForItsScan(t *testing.T) {
	old := release("1.0.0", ScanUnfinished, 0)
	for _, c := range []struct {
		name, eco string
		newest    Candidate
		want      string
	}{
		{"unscanned", "npm", release("1.0.1", ScanUnfinished, time.Hour), "1.0.0"},
		{"scanned clean", "npm", release("1.0.1", ScanClean, time.Hour), "1.0.1"},
		{"scanned, with a note", "npm", release("1.0.1", ScanComplete, time.Hour), "1.0.1"},
		{"the limit ends the hold without any scan", "npm", release("1.0.1", ScanUnfinished, HoldFor), "1.0.1"},
		{"one minute before it", "npm", release("1.0.1", ScanUnfinished, HoldFor-time.Minute), "1.0.0"},
		{"discovery time not known", "npm", release("1.0.1", ScanUnfinished, 0), "1.0.1"},
		{"a clock ahead of ours", "npm", release("1.0.1", ScanUnfinished, -time.Hour), "1.0.1"},
		{"a registry that does not hold", "maven", release("1.0.1", ScanUnfinished, time.Hour), "1.0.1"},
		{"another one", "alpine", release("1.0.1", ScanUnfinished, time.Hour), "1.0.1"},
		{"the other name of a registry", "crates.io", release("1.0.1", ScanUnfinished, time.Hour), "1.0.0"},
	} {
		p := PickAt(c.eco, "1.0.0", []Candidate{old, c.newest}, holdNow)
		if p.Latest != c.want || p.Safest != c.want {
			t.Errorf("%s: latest %q safest %q, want %q", c.name, p.Latest, p.Safest, c.want)
		}
		if p := PickAt(c.eco, "1.0.1", []Candidate{old, c.newest}, holdNow); p.Latest != "1.0.1" || p.Safest != "1.0.1" || p.Stable != "1.0.1" || len(p.Held) != 0 {
			t.Errorf("%s, and it runs: %+v", c.name, p)
		}
		if held := c.want == "1.0.0"; held != (len(p.Held) == 1) {
			t.Errorf("%s: held %+v", c.name, p.Held)
		} else if held && (p.Held[0].Version != "1.0.1" || p.Held[0].Reason != ReasonScanPending ||
			!p.Held[0].Until.Equal(time.UnixMilli(*c.newest.DiscoveredAtMs).Add(HoldFor))) {
			t.Errorf("%s: %+v", c.name, p.Held[0])
		}
	}
}

// A package we meet for the first time gets all its releases on one day. Its old ones
// are not new, so they are not held.
func TestAnOldReleaseDiscoveredTodayIsNotHeld(t *testing.T) {
	old, fresh := release("1.0.0", ScanUnfinished, time.Hour), release("1.0.1", ScanUnfinished, time.Hour)
	year, hour := holdNow.AddDate(-1, 0, 0).UnixMilli(), holdNow.Add(-2*time.Hour).UnixMilli()
	old.PublishedAtMs, fresh.PublishedAtMs = &year, &hour
	p := PickAt("npm", "", []Candidate{old, fresh}, holdNow)
	if p.Latest != "1.0.0" || !reflect.DeepEqual(p.Rolling, []string{"1.0.0"}) || len(p.Held) != 1 {
		t.Errorf("latest %q rolling %v held %+v", p.Latest, p.Rolling, p.Held)
	}
}

func TestAPickEmptiedByTheHoldSaysSo(t *testing.T) {
	c := release("1.0.0", ScanUnfinished, time.Hour)
	p := PickAt("npm", "0.9.0", []Candidate{c}, holdNow)
	for _, k := range []string{"latest", "safest", "stable"} {
		if p.Reasons[k] != ReasonScanPending {
			t.Errorf("%s: reason %q", k, p.Reasons[k])
		}
	}
	if p.Reasons["rolling"] == ReasonScanPending {
		t.Error("rolling is empty for want of dates, not because of the hold")
	}
	if p.Latest != "" || p.Parity != "1.0.0" || len(p.Held) != 1 {
		t.Errorf("%+v", p)
	}
}

func TestSafestPrefersAScannedReleaseOnTheLine(t *testing.T) {
	u, done, clean := ScanUnfinished, ScanComplete, ScanClean
	exposed := release("4.17.22", clean, 0)
	exposed.Exposed = true
	for _, c := range []struct {
		name string
		in   []Candidate
		want string
	}{
		{"nothing scanned", []Candidate{release("4.17.21", u, 0), release("4.17.20", u, 0)}, "4.17.21"},
		{"an older patch is scanned", []Candidate{release("4.17.21", u, 0), release("4.17.20", clean, 0), release("4.17.19", clean, 0)}, "4.17.20"},
		{"a scan with a note is not clean", []Candidate{release("4.17.21", u, 0), release("4.17.20", done, 0)}, "4.17.21"},
		{"another line never wins", []Candidate{release("4.17.21", u, 0), release("4.16.9", clean, 0), release("3.0.0", clean, 0)}, "4.17.21"},
		{"a vulnerable one never wins", []Candidate{release("4.17.21", u, 0), exposed}, "4.17.21"},
		{"a pre-release never wins", []Candidate{release("4.17.21", u, 0), release("4.17.22-rc.1", clean, 0)}, "4.17.21"},
	} {
		if p := PickAt("npm", "", c.in, holdNow); p.Safest != c.want || p.Latest != "4.17.21" {
			t.Errorf("%s: safest %q latest %q, want %q", c.name, p.Safest, p.Latest, c.want)
		}
	}
}

func TestTheHoldNeverMovesStableDown(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	fresh, old := now.Add(-time.Hour).UnixMilli(), now.Add(-90*24*time.Hour).UnixMilli()
	scanned := func(v string) Candidate {
		return Candidate{Version: v, PublishedAtMs: &old, DiscoveredAtMs: &old, Scan: ScanClean}
	}
	pending := func(v string) Candidate {
		return Candidate{Version: v, PublishedAtMs: &fresh, DiscoveredAtMs: &fresh, Scan: ScanUnfinished}
	}
	malware := func(v string) Candidate { return Candidate{Version: v, Malware: true, PublishedAtMs: &old} }
	exposed := func(c Candidate) Candidate { c.Exposed = true; return c }
	for _, c := range []struct {
		name, running, stable, reason string
		candidates                    []Candidate
	}{
		{"the running version is held", "1.5.0", "1.5.0", "", []Candidate{scanned("1.4.9"), pending("1.5.0")}},
		{"it is the only version", "1.5.0", "1.5.0", "", []Candidate{pending("1.5.0")}},
		{"the running version is held and vulnerable", "1.5.0", "", ReasonScanPending, []Candidate{scanned("1.4.9"), exposed(pending("1.5.0")), pending("1.5.1")}},
		{"the fix is held", "1.5.0", "", ReasonScanPending, []Candidate{scanned("1.4.9"), exposed(scanned("1.5.0")), pending("1.5.1")}},
		{"a scanned fix is further up", "1.5.0", "1.6.0", "", []Candidate{scanned("1.4.9"), exposed(scanned("1.5.0")), pending("1.5.1"), scanned("1.6.0")}},
		{"the fix was below it anyway", "1.5.0", "1.4.9", "", []Candidate{scanned("1.4.9"), exposed(scanned("1.5.0")), pending("1.9.0")}},
		// The caller removes malware, so the running version is no candidate.
		{"the running version is malware", "1.5.0", "1.4.9", "", []Candidate{scanned("1.4.9"), pending("3.0.0")}},
		{"it is malware, and the fix is held", "1.5.0", "1.4.9", "", []Candidate{scanned("1.4.9"), malware("1.5.0"), pending("1.5.1")}},
		{"it is malware by the row of another spelling", "v1.5.0", "1.4.9", "", []Candidate{scanned("1.4.9"), scanned("1.5.0"), malware("v1.5.0"), pending("1.5.1")}},
		{"it is malware, and only another major is free", "1.5.0", "3.0.0", "", []Candidate{malware("1.5.0"), pending("1.5.1"), scanned("3.0.0")}},
		{"the fix is held, and only another major is free", "1.5.0", "", ReasonScanPending, []Candidate{exposed(scanned("1.5.0")), pending("1.5.1"), scanned("3.0.0")}},
		{"the only fix is another major", "1.5.0", "3.0.0", "", []Candidate{exposed(scanned("1.5.0")), scanned("3.0.0"), pending("3.0.1")}},
	} {
		p := PickAt("npm", c.running, c.candidates, now)
		if want := map[string]string{ReasonScanPending: "1.5.1"}[c.reason]; p.StableHeld != want {
			t.Errorf("%s: held fix %q, want %q", c.name, p.StableHeld, want)
		}
		if p.Stable != c.stable || p.Reasons["stable"] != c.reason {
			t.Errorf("%s: stable %q (%q), want %q (%q)", c.name, p.Stable, p.Reasons["stable"], c.stable, c.reason)
		}
	}
}

func TestTheHoldEndsADayAfterTheEarlierDate(t *testing.T) {
	ago := func(h int) *int64 { ms := holdNow.Add(-time.Duration(h) * time.Hour).UnixMilli(); return &ms }
	for _, c := range []struct {
		name                  string
		published, discovered *int64
		hoursLeft             int // 0: not held
	}{
		{"published before we found it", ago(10), ago(1), 14},
		{"found before the date it gives", ago(1), ago(10), 14},
		{"discovery unknown", ago(1), nil, 23},
		{"discovery in the future", ago(1), ago(-5), 23},
		{"publication in the future", ago(-5), ago(1), 23},
		{"publication unknown", nil, ago(1), 23},
		{"published over a day ago", ago(30), ago(1), 0},
		{"no usable time", ago(-1), ago(-1), 0},
		{"no time", nil, nil, 0},
	} {
		until, held := HeldUntil("npm", Candidate{Version: "1.0.0", Scan: ScanUnfinished, PublishedAtMs: c.published, DiscoveredAtMs: c.discovered}, holdNow)
		if held != (c.hoursLeft > 0) || (held && !until.Equal(holdNow.Add(time.Duration(c.hoursLeft)*time.Hour))) {
			t.Errorf("%s: held %v until %s, want %d h", c.name, held, until, c.hoursLeft)
		}
	}
}

// A missing scan is no finding, so it never moves Safest below what runs.
func TestSafestStaysAtOrAboveAnUnscannedRunningVersion(t *testing.T) {
	clean, unscanned := release("1.5.0", ScanClean, 0), release("1.5.2", ScanUnfinished, 0)
	noted, exposed := release("1.5.2", ScanComplete, 0), unscanned
	exposed.Exposed = true
	for _, c := range []struct {
		name, running string
		in            []Candidate
		want          string
	}{
		{"it is the newest", "1.5.2", []Candidate{clean, unscanned}, "1.5.2"},
		{"a scanned one is above it", "1.5.2", []Candidate{clean, unscanned, release("1.5.3", ScanClean, 0), release("1.5.4", ScanUnfinished, 0)}, "1.5.3"},
		{"it is held", "1.5.3", []Candidate{clean, release("1.5.3", ScanUnfinished, time.Hour)}, "1.5.3"},
		{"its scan noted something", "1.5.2", []Candidate{clean, noted}, "1.5.0"},
		{"it is vulnerable", "1.5.2", []Candidate{clean, exposed}, "1.5.0"},
		{"another version runs", "1.5.0", []Candidate{clean, unscanned}, "1.5.0"},
	} {
		if p := PickAt("npm", c.running, c.in, holdNow); p.Safest != c.want {
			t.Errorf("%s: safest %q, want %q", c.name, p.Safest, c.want)
		}
	}
}

func TestMalwareIsNeverPicked(t *testing.T) {
	bad := release("2.0.0", ScanClean, 30*24*time.Hour)
	bad.Malware, bad.PublishedAtMs = true, bad.DiscoveredAtMs
	p := PickAt("npm", "2.0.0", []Candidate{release("1.0.0", ScanClean, 0), release("2.0.0", ScanClean, 0), bad}, holdNow)
	if p.Latest != "1.0.0" || p.Safest != "1.0.0" || p.Stable != "1.0.0" || p.Parity != "1.0.0" || len(p.Rolling) != 0 {
		t.Errorf("%+v", p)
	}
}

// A caller that knows nothing of scans gives a version and its date. Nothing is held for it.
func TestACallerWithoutScansHoldsNothing(t *testing.T) {
	hour := holdNow.Add(-time.Hour).UnixMilli()
	p := PickAt("npm", "1.0.0", []Candidate{{Version: "1.0.0"}, {Version: "1.0.1", PublishedAtMs: &hour, DiscoveredAtMs: &hour}}, holdNow)
	if p.Latest != "1.0.1" || p.Safest != "1.0.1" || len(p.Held) != 0 || !reflect.DeepEqual(p.Rolling, []string{"1.0.1"}) {
		t.Errorf("%+v", p)
	}
	// One row that tells is enough to hold it.
	p = PickAt("npm", "", []Candidate{{Version: "1.0.0"}, {Version: "1.0.1", PublishedAtMs: &hour}, {Version: "1.0.1", Scan: ScanUnfinished}}, holdNow)
	if p.Latest != "1.0.0" || len(p.Held) != 1 {
		t.Errorf("%+v", p)
	}
}

func TestTheRunningVersionIsNeverHeld(t *testing.T) {
	fresh := release("2.0.0", ScanUnfinished, time.Hour)
	fresh.Exposed = true
	fresh.PublishedAtMs = fresh.DiscoveredAtMs
	for _, running := range []string{"2.0.0", "2.0"} { // PyPI: one release
		p := PickAt("pypi", running, []Candidate{release("1.0.0", ScanClean, 0), fresh}, holdNow)
		if len(p.Held) != 0 || len(p.Rolling) != 1 || p.Rolling[0] != "2.0.0" {
			t.Errorf("running %s: held %v, rolling %v", running, p.Held, p.Rolling)
		}
	}
	if p := PickAt("pypi", "1.0.0", []Candidate{release("1.0.0", ScanClean, 0), fresh}, holdNow); len(p.Held) != 1 {
		t.Errorf("another version runs: held %v", p.Held)
	}
}

// Nothing left is not the same as nothing that qualifies.
func TestTheReasonsWhenEveryVersionIsHeld(t *testing.T) {
	in := []Candidate{release("1.0.0", ScanUnfinished, 2*time.Hour), release("1.1.0", ScanUnfinished, time.Hour)}
	for i := range in {
		in[i].PublishedAtMs = nil
	}
	p := PickAt("npm", "", in, holdNow)
	want := map[string]string{"latest": ReasonScanPending, "safest": ReasonScanPending, "stable": "no-running-version", "rolling": "no-dates"}
	for name, reason := range want {
		if p.Reasons[name] != reason {
			t.Errorf("%s: %q, want %q", name, p.Reasons[name], reason)
		}
	}
	if p := PickAt("npm", "0.9.0", in, holdNow); p.Reasons["stable"] != ReasonScanPending || p.StableHeld != "1.1.0" {
		t.Errorf("stable: %q, held %q", p.Reasons["stable"], p.StableHeld)
	}
}
