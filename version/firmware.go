package version

import (
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// A BIOS code such as R2FET55W, and a dotted version.
var (
	biosCode   = regexp.MustCompile(`^[A-Za-z0-9]{6,12}$`)
	biosDotted = regexp.MustCompile(`\b\d+(?:\.\d+)+[a-z]?\b`)
)

// BIOSVersions reads the versions in the text a BIOS reports about itself (DMI
// "bios_version"), as the vendor's advisories write them: "R2FET55W (1.35 )" is
// 1.35 and R2FET55W, "S70 Ver. 01.09.10" is 01.09.10, "1.15.0" is itself.
func BIOSVersions(text string) []string {
	out := biosDotted.FindAllString(text, -1)
	if fields := strings.Fields(text); len(fields) > 0 && biosCode.MatchString(fields[0]) {
		out = append(out, fields[0])
	}
	if len(out) > 0 && !slices.Contains(out[1:], out[0]) {
		return out
	}

	return slices.Compact(out)
}

// CompareFirmware orders two firmware versions. format is the device's version
// format as the LVFS catalogue names it ("triplet", "hex", "dell-bios", ...), or
// "" when it is not known.
//
// ok is false when the two cannot be ordered with certainty: an empty version,
// vendor codes that differ ("N3HET75W" and "N3HET76W" follow no public rule), or
// two versions of a different shape. A caller must treat that as "not decided",
// never as equal: a guess here is a false finding or a missed one.
func CompareFirmware(format, a, b string) (cmp int, ok bool) {
	a, b = cleanFirmware(a), cleanFirmware(b)
	if a == "" || b == "" {
		return 0, false
	}
	if a == b {
		return 0, true
	}
	// "plain" is the vendor saying the text has no order.
	if strings.EqualFold(format, "plain") {
		return 0, false
	}
	if strings.EqualFold(format, "hex") || (strings.HasPrefix(a, "0x") && strings.HasPrefix(b, "0x")) {
		x, okX := new(big.Int).SetString(strings.TrimPrefix(a, "0x"), 16)
		y, okY := new(big.Int).SetString(strings.TrimPrefix(b, "0x"), 16)
		if !okX || !okY {
			return 0, false
		}

		return x.Cmp(y), true
	}
	return compareFirmwareParts(strings.Split(a, "."), strings.Split(b, "."))
}

// cleanFirmware is the comparable text: lower case, no "v" before a digit.
func cleanFirmware(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > 1 && s[0] == 'v' && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}

	return s
}

// compareFirmwareParts orders dotted versions. A missing part counts as zero
// only when every further part is a number.
func compareFirmwareParts(a, b []string) (int, bool) {
	for i := 0; i < max(len(a), len(b)); i++ {
		x, y := "0", "0"
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		if x == y {
			continue
		}
		numX, sufX, okX := firmwarePart(x)
		numY, sufY, okY := firmwarePart(y)
		if !okX || !okY {
			return 0, false
		}
		if c := numX.Cmp(numY); c != 0 {
			// Every later part has to be readable too: "1.2" against "1.3-beta".
			return c, readableFirmware(a[min(i+1, len(a)):]) && readableFirmware(b[min(i+1, len(b)):])
		}
		// 2.50 and 2.50b: a letter follows the plain release.
		return strings.Compare(sufX, sufY), true
	}

	return 0, true
}

func readableFirmware(parts []string) bool {
	for _, p := range parts {
		if _, _, ok := firmwarePart(p); !ok {
			return false
		}
	}

	return true
}

// firmwarePart reads digits with at most one letter after them.
func firmwarePart(s string) (*big.Int, string, bool) {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 0 || len(s)-i > 1 || (len(s) > i && (s[i] < 'a' || s[i] > 'z')) {
		return nil, "", false
	}
	n, ok := new(big.Int).SetString(s[:i], 10)

	return n, s[i:], ok
}

// FormatRaw is the format of a version that is only known as the 32-bit number
// the computer's UEFI reports (ESRT "fw_version"). How it is written depends on
// the device, and only the vendor's release in the catalogue says which way.
const FormatRaw = "uint32"

// FirmwareText writes a raw version, a decimal number of 32 bits, in the LVFS
// format. ok is false for a format that has no such rule.
func FirmwareText(raw, format string) (text string, ok bool) {
	n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 32)
	if err != nil {
		return "", false
	}
	v := uint32(n)
	bcd := func(b uint32) uint32 { return (b>>4&0xf)*10 + b&0xf }
	a, b, c, d := v>>24, v>>16&0xff, v>>8&0xff, v&0xff
	switch strings.ToLower(format) {
	case "number":
		return strconv.FormatUint(n, 10), true
	case "hex":
		return fmt.Sprintf("0x%08x", v), true
	case "quad":
		return fmt.Sprintf("%d.%d.%d.%d", a, b, c, d), true
	case "triplet":
		return fmt.Sprintf("%d.%d.%d", a, b, v&0xffff), true
	case "pair":
		return fmt.Sprintf("%d.%d", v>>16, v&0xffff), true
	case "bcd":
		return fmt.Sprintf("%d.%d.%d.%d", bcd(a), bcd(b), bcd(c), bcd(d)), true
	case "intel-me":
		return fmt.Sprintf("%d.%d.%d.%d", v>>29&0x7+11, a&0x1f, b, v&0xffff), true
	case "intel-me2":
		return fmt.Sprintf("%d.%d.%d.%d", v>>28, a&0xf, b, v&0xffff), true
	case "intel-csme19":
		return fmt.Sprintf("%d.%d.%d.%d", v>>29&0x7+19, a&0x1f, b, v&0xffff), true
	case "surface-legacy":
		return fmt.Sprintf("%d.%d.%d", v>>22&0x3ff, v>>10&0xfff, v&0x3ff), true
	case "surface":
		return fmt.Sprintf("%d.%d.%d", a, v>>8&0xffff, d), true
	case "dell-bios":
		return fmt.Sprintf("%d.%d.%d", b, c, d), true
	case "dell-bios-msb":
		return fmt.Sprintf("%d.%d.%d", a, b, c), true
	}

	return "", false
}
