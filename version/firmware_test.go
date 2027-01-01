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

func TestFirmwareText(t *testing.T) {
	for _, c := range []struct{ raw, format, want string }{
		{"65571", "triplet", "0.1.35"},
		{"65571", "quad", "0.1.0.35"},
		{"65571", "pair", "1.35"},
		{"65571", "number", "65571"},
		{"65571", "hex", "0x00010023"},
		{"268505104", "bcd", "10.1.10.10"},
		{"3222538143", "intel-me", "17.0.20.1951"},
		{"2150566361", "intel-me2", "8.0.47.2521"},
		{"75776", "dell-bios", "1.40.0"},
		{"19398656", "dell-bios-msb", "1.40.0"},
		{"51383559", "surface", "3.4109.7"},
		{"65571", "plain", ""},
		{"65571", "", ""},
		{"4294967296", "quad", ""},
		{"0.1.35", "triplet", ""},
	} {
		got, ok := FirmwareText(c.raw, c.format)
		if got != c.want || ok != (c.want != "") {
			t.Errorf("%s as %q: %q %t, want %q", c.raw, c.format, got, ok, c.want)
		}
	}
}
