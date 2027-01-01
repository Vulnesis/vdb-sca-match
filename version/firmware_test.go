package version

import (
	"slices"
	"testing"
)

func TestCompareFirmware(t *testing.T) {
	for _, c := range []struct {
		format, a, b string
		want         int
		ok           bool
	}{
		{"triplet", "1.2.3", "1.2.10", -1, true},
		{"triplet", "1.50", "1.50.0", 0, true},
		{"triplet", "V1.50", "1.49", 1, true},
		{"quad", "20.0.1.2", "20.0.1.2", 0, true},
		{"", "2.50", "2.50b", -1, true},
		{"", "2.50c", "2.50b", 1, true},
		{"dell-bios", "1.9.0", "1.10.0", -1, true},
		{"number", "51730", "51731", -1, true},
		{"hex", "0x0a704108", "0x0a70410a", -1, true},
		{"hex", "0xA704108", "0x0a704108", 0, true},
		{"", "99999999999999999999.1", "100000000000000000000.1", -1, true},
		// Not decided.
		{"plain", "2023-a", "2023-b", 0, false},
		{"", "N3HET75W", "N3HET76W", 0, false},
		{"", "51730A10", "51730A20", 0, false},
		{"", "1.2", "1.3-beta", 0, false},
		{"", "1.3.x", "1.4", 0, false},
		{"", "2.50(aazi.0)c0", "2.49", 0, false},
		{"", "0x10", "10", 0, false},
		{"hex", "0xzz", "0x10", 0, false},
		{"", "", "1.0", 0, false},
		// The same text is the same version in every format.
		{"plain", "51730A10", "51730a10", 0, true},
	} {
		got, ok := CompareFirmware(c.format, c.a, c.b)
		if ok != c.ok || (ok && got != c.want) {
			t.Errorf("CompareFirmware(%q, %q, %q) = %d, %t; want %d, %t", c.format, c.a, c.b, got, ok, c.want, c.ok)
		}
		// The other way round must agree.
		back, okBack := CompareFirmware(c.format, c.b, c.a)
		if okBack != ok || (ok && back != -got) {
			t.Errorf("CompareFirmware(%q, %q, %q) = %d, %t; not the reverse of %d, %t", c.format, c.b, c.a, back, okBack, got, ok)
		}
	}
}

func TestBIOSVersions(t *testing.T) {
	for text, want := range map[string][]string{
		"R2FET55W (1.35 )":  {"1.35", "R2FET55W"},
		"M2WKT5AA":          {"M2WKT5AA"},
		"S70 Ver. 01.09.10": {"01.09.10"},
		"1.15.0":            {"1.15.0"},
		"P2.90":             nil,
		"F.42":              nil,
		"":                  nil,
	} {
		if got := BIOSVersions(text); !slices.Equal(got, want) {
			t.Errorf("BIOSVersions(%q) = %q, want %q", text, got, want)
		}
	}
}
