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
		p := PickAt(c.eco, "1.0.1", []Candidate{old, c.newest}, holdNow)
		if p.Latest != c.want || p.Safest != c.want {
			t.Errorf("%s: latest %q safest %q, want %q", c.name, p.Latest, p.Safest, c.want)
		}
		if p.Stable != "1.0.1" {
			t.Errorf("%s: stable %q, want the version that runs", c.name, p.Stable)
		}
		if p.Parity != "1.0.1" {
			t.Errorf("%s: parity %q, it is no safety pick and is not held", c.name, p.Parity)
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
		return Candidate{Version: v, PublishedAtMs: &fresh, DiscoveredAtMs: &fresh}
	}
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
