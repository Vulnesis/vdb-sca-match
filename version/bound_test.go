package version

import (
	"encoding/json"
	"os"
	"testing"
)

func TestAPackageURLAsBound(t *testing.T) {
	for _, c := range []struct {
		version, lower, before, upTo string
		in, ok                       bool
	}{
		{"4.2.14", "4.2", "pkg:pypi/django@4.2.15", "", true, true},
		{"4.2.15", "4.2", "pkg:pypi/django@4.2.15", "", false, true},
		{"4.2.15", "4.2", "", "pkg:pypi/django@4.2.15?x=1#y", true, true},
		{"4.1.0", "pkg:pypi/django@4.2", "4.2.15", "", false, true},
		{"4.2.14", "4.2", "pkg:pypi/django", "", false, false},
	} {
		if in, ok := Within("pypi", "", c.version, c.lower, c.before, c.upTo); in != c.in || ok != c.ok {
			t.Errorf("%+v: %v, %v", c, in, ok)
		}
	}
	for in, want := range map[string]string{
		"pkg:npm/%40a/b@1.0.0": "1.0.0", "pkg:npm/@a/b@1.0.0": "1.0.0", "pkg:npm/@a/b": "pkg:npm/@a/b", "pkg:pypi/x@": "pkg:pypi/x@",
		"pkg:pypi/x@1.0%2Blocal": "1.0+local", "1.0.0": "1.0.0", "": "",
	} {
		if got := boundVersion(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func TestWithinFromAWildcardSegment(t *testing.T) {
	for _, c := range []struct {
		eco, lower, version string
		want                bool
	}{
		{"npm", "1.2.x", "1.1.9", false},
		{"npm", "1.2.x", "1.2.0", true},
		{"npm", "1.2.x", "1.2.7", true},
		{"npm", "1.2.*", "1.1.9", false},
		{"npm", "1.2.*", "1.2.7", true},
		{"npm", "v1.x", "0.9.0", false},
		{"npm", "v1.x", "1.0.0", true},
		{"npm", "x.1", "0.1.0", true},
		{"pypi", "1.2.*", "1.1.9", false},
		{"pypi", "1.2.*", "1.2.7", true},
		{"maven", "1.2.x", "1.2.7", true},
		{"", "14.1.x", "14.1.4", true},
		{"", "14.1.x", "13.1.5", false},
	} {
		if in, ok := Within(c.eco, "", c.version, c.lower, "20.0.0", ""); in != c.want || !ok {
			t.Errorf("%s from %s: %s in range %v (known %v), want %v", c.eco, c.lower, c.version, in, ok, c.want)
		}
	}
}

func TestLineEnd(t *testing.T) {
	raw, err := os.ReadFile("testdata/line_ends.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		End, Want string
		Unread    bool
		Through   *bool // set when the end carries its sign: is the version in want inside?
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("%d cases, %v", len(cases), err)
	}
	for _, c := range cases {
		if c.Through == nil {
			if got, read := LineEnd(c.End); got != c.Want || read != (c.End != c.Want) {
				t.Errorf("%q: %q, %v, want %q", c.End, got, read, c.Want)
			}
		}
		for _, fields := range [][2]string{{c.End, ""}, {"", c.End}} {
			_, before, upTo := Bounds("", fields[0], fields[1])
			if c.Through == nil {
				if before != fields[0] || upTo != fields[1] {
					t.Errorf("%q changed: %q, %q", fields, before, upTo)
				}
				continue
			}
			if before != "" {
				before, _ = LineEnd(before)
			} else if line, read := LineEnd(upTo); read {
				before, upTo = line, ""
			}
			if before+upTo != c.Want || (upTo != "") != *c.Through {
				t.Errorf("%q: before %q, up to %q, want %q, inside %v", fields, before, upTo, c.Want, *c.Through)
			}
		}
		if got := Unread(c.End); got != c.Unread {
			t.Errorf("%q unread: %v, want %v", c.End, got, c.Unread)
		}
	}
}

// A pre-release of the start comes before a range whose end is not read; a release behind it is not known.
func TestWithinAnUnreadEnd(t *testing.T) {
	raw, err := os.ReadFile("testdata/unread_ranges.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Start, End, Version string
		Type                string // any when empty
		Before              bool
		Beside              json.RawMessage // another range of the vulnerability: TestTheTableOfUnreadRanges
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) == 0 {
		t.Fatalf("%d cases, %v", len(cases), err)
	}
	for _, c := range cases {
		if c.Beside != nil {
			continue
		}
		for _, versionType := range []string{"", "custom", "semver"} {
			if c.Type != "" && c.Type != versionType {
				continue
			}
			if in, known := Within("", versionType, c.Version, c.Start, c.End, ""); in || known != c.Before {
				t.Errorf("%q %+v: in %v, known %v", versionType, c, in, known)
			}
		}
	}
}

// A version behind every entry of a list is outside. Between two entries nobody can say.
func TestWithinAListOfEnds(t *testing.T) {
	for _, c := range []struct {
		version, before, upTo string
		known                 bool
	}{
		{"21.1R3", "19.4R2-S8, 19.4R3-S10", "", true},
		{"19.4R3-S10", "19.4R2-S8, 19.4R3-S10", "", true},
		{"19.4R3-S10", "", "19.4R2-S8, 19.4R3-S10", false},
		{"19.4R3-S9", "19.4R2-S8, 19.4R3-S10", "", false},
		{"3.0.0", "2.9.1, 3.0.1", "", false},
		{"3.0.2", "3.0.1, 2.9.1", "", true},
		{"2.5.0", "2.4.9-alpha3, 2.4.8-p3", "", true},
		{"6.0.2", "< 6.0.2, < 5.2.6", "", true},
		{"6.0.2", "<= 6.0.2, < 5.2.6", "", false},
		{"6.0.3", "<= 6.0.2, < 5.2.6", "", true},
		{"7.4.5", "7.4.4 build 9403,7.4.5 build 9420", "", false},
		{"7.4.6", "7.4.4 build 9403,7.4.5 build 9420", "", true},
		{"9.0.0", "2.0, 3.x", "", true},
		{"9.0.0", "2.0, unspecified", "", false},
		{"9.0.0", "2.0, 3.0 or later", "", false},
		{"9.0.0", "2.0, *", "", false},
		{"9.0.0", ",", "", false},
	} {
		if in, known := Within("", "custom", c.version, "1.0", c.before, c.upTo); in || known != c.known {
			t.Errorf("%+v: in %v, known %v", c, in, known)
		}
	}
}

func TestWithinAnEndThatNamesAnUpdate(t *testing.T) {
	for _, c := range []struct {
		version, before, upTo string
		in, ok                bool
	}{
		{"1.2.0", "", "1.2.0 Interim Fix 009", true, true},
		{"1.2.1", "", "1.2.0 Interim Fix 009", false, true},
		{"1.2.0", "1.2.0 Update 3", "", true, true},
		{"1.2.1", "1.2.0 Update 3", "", false, true},
		{"0.9.0", "", "1.2.0 Interim Fix 009", false, true},
		{"1.2.0", "", "1.2.0", true, true},
		{"1.2.1", "", "1.2.0", false, true},
		{"5.0.0", "", "4.5.5 or later", false, false},
		{"1.5.0", "", "1.x", true, true},
		{"1.5.0", "2.0", "1.x", true, true},
		{"2.5.0", "pkg:pypi/x@2.0.0?a=b", "", false, true},
		{"1.5.0", "1.x", "", true, true},
		{"2.0.0", "", "1.x", false, true},
		{"5.0.0", "<4", "", false, true},
		{"4", "", "<4", false, true},
		{"4", "<=4", "", true, true},
		{"5.0.0", "< 6.0.2, < 5.2.6", "", false, false},
		{"5.0.0", "", "4.1,4.2", false, true},
		{"0.9.0", "<4", "", false, true},
	} {
		if in, ok := Within("generic", "", c.version, "1.0.0", c.before, c.upTo); in != c.in || ok != c.ok {
			t.Errorf("generic %+v: %v, %v", c, in, ok)
		}
		if in, ok := Within("npm", "", c.version, "1.0.0", c.before, c.upTo); in != c.in || ok != c.ok {
			t.Errorf("%+v: %v, %v", c, in, ok)
		}
	}
}
