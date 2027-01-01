package match

import (
	"context"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/Vulnesis/vdb-sca-match/version"
)

// firmwareRule is one condition of a catalogue release ("FirmwareRelease".requirements).
type firmwareRule struct {
	Kind    string `json:"kind"`
	Of      string `json:"of"`
	Compare string `json:"compare"`
	Version string `json:"version"`
}

// answer is yes, no, or not known. Not known is the zero value.
type answer int

const (
	unknown answer = iota
	no
	yes
)

// releaseFor tells whether a catalogue release is meant for this hardware. One
// GUID can stand for the firmware of several vendors (a TPM has one in the
// machines of six), so the GUID alone does not answer it. requirements is
// {"any": [[rule, ...], ...]}; {} is a release for every device with the GUID.
func releaseFor(requirements []byte, fw Firmware) answer {
	var req struct {
		Any [][]firmwareRule `json:"any"`
	}
	if len(requirements) > 0 {
		if err := json.Unmarshal(requirements, &req); err != nil {
			return unknown
		}
	}
	result := no
	branched := false
	for _, rules := range req.Any {
		all := yes
		for _, r := range rules {
			branched = branched || r.Kind == "branch"
			switch r.meets(fw) {
			case no:
				all = no
			case unknown:
				if all == yes {
					all = unknown
				}
			}
		}
		if all == yes {
			return yes
		}
		if all == unknown {
			result = unknown
		}
	}
	if len(req.Any) == 0 {
		result = yes
	}
	// A device on another branch (coreboot in the place of the vendor's BIOS)
	// does not take the releases of the normal one.
	if fw.Branch != "" && !branched {
		return no
	}

	return result
}

func (r firmwareRule) meets(fw Firmware) answer {
	switch r.Kind {
	case "branch":
		return is(strings.EqualFold(r.Of, fw.Branch))
	case "hardware", "not_hardware":
		if len(fw.HardwareIDs) == 0 {
			return unknown
		}
		has := slices.ContainsFunc(strings.Split(strings.ToLower(r.Of), "|"), func(id string) bool {
			return slices.Contains(lowerAll(fw.HardwareIDs), strings.TrimSpace(id))
		})

		return is(has == (r.Kind == "hardware"))
	case "firmware":
		switch r.Of {
		case "vendor-id":
			if len(fw.VendorIDs) == 0 {
				return unknown
			}
			result := no
			for _, id := range fw.VendorIDs {
				if a := compareRule("", id, r.Compare, r.Version); a == yes {
					return yes
				} else if a == unknown {
					result = unknown
				}
			}

			return result
		case "":
			// "At least version x" is a step the update needs first. An older
			// device is still one that the release is for.
			if r.Compare == "ge" || r.Compare == "gt" {
				return yes
			}

			return compareRule(fw.Format, fw.Version, r.Compare, r.Version)
		}
	}

	// A condition on the bootloader or on another device.
	return unknown
}

func compareRule(format, have, compare, want string) answer {
	if have == "" {
		return unknown
	}
	switch compare {
	case "regex":
		re, err := regexp.Compile(want)
		if err != nil {
			return unknown
		}

		return is(re.MatchString(have))
	case "glob":
		ok, err := path.Match(want, have)
		if err != nil {
			return unknown
		}

		return is(ok)
	case "eq", "ne":
		same := strings.EqualFold(have, want)
		if c, ok := version.CompareFirmware(format, have, want); ok {
			same = c == 0
		}

		return is(same == (compare == "eq"))
	}
	c, ok := version.CompareFirmware(format, have, want)
	if !ok {
		return unknown
	}
	switch compare {
	case "le":
		return is(c <= 0)
	case "lt":
		return is(c < 0)
	case "ge":
		return is(c >= 0)
	case "gt":
		return is(c > 0)
	}

	return unknown
}

func is(b bool) answer {
	if b {
		return yes
	}

	return no
}

// FirmwareRelease is one version in the vendor's catalogue.
type FirmwareRelease struct {
	Name, Vendor, Version, Format string
	Urgency, DetailsURL           string
	FixesCVEs                     []string
	ReleasedAt                    int64 // ms, 0 when not known

	requirements []byte
}

// NewestFirmware gives the newest catalogue release for this hardware, and
// whether it is newer than the installed version. The release is nil when the
// catalogue has none that is surely for this device and can be ordered against
// the installed version: the latest version is then not known, which is not the
// same as up to date.
func NewestFirmware(ctx context.Context, q Querier, fw Firmware) (newest *FirmwareRelease, newer bool, err error) {
	if strings.TrimSpace(fw.Version) == "" {
		return nil, false, nil
	}
	releases, err := firmwareReleases(ctx, q, fw.GUIDs)
	if err != nil {
		return nil, false, err
	}
	for i, r := range releases {
		have := fw.as(r)
		if releaseFor(r.requirements, have) != yes {
			continue
		}
		c, ok := version.CompareFirmware(have.Format, r.Version, have.Version)
		if !ok {
			continue
		}
		if newest != nil {
			if best, ok := version.CompareFirmware(have.Format, r.Version, newest.Version); !ok || best <= 0 {
				continue
			}
		}
		newest, newer = &releases[i], c > 0
	}

	return newest, newer, nil
}

// as is the firmware with its version in the release's format, so that the two can
// be compared. The version is "" when that is not certain: the two are known to be
// in different formats, or a raw number would be written in another shape than the
// release's own version.
func (fw Firmware) as(r FirmwareRelease) Firmware {
	switch {
	case strings.EqualFold(fw.Format, version.FormatRaw):
		text, ok := version.FirmwareText(fw.Version, r.Format)
		if !ok || strings.Count(text, ".") != strings.Count(r.Version, ".") {
			text = ""
		}
		fw.Version, fw.Format = text, r.Format
	case fw.Format == "":
		fw.Format = r.Format
	case r.Format != "" && !strings.EqualFold(fw.Format, r.Format):
		fw.Version = ""
	}

	return fw
}
