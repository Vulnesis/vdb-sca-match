package match

import (
	"context"
	"testing"
)

func TestReleaseFor(t *testing.T) {
	dell := Firmware{Version: "1.5.0", VendorIDs: []string{"PCI:0x1028"}, HardwareIDs: []string{"AAAA-1"}}
	onBranch := dell
	onBranch.Branch = "coreboot"
	for _, c := range []struct {
		name, req string
		fw        Firmware
		want      answer
	}{
		{"no conditions", `{}`, dell, yes},
		{"no conditions, no details of the device", ``, Firmware{Version: "1"}, yes},
		{"vendor", `{"any":[[{"kind":"firmware","of":"vendor-id","compare":"regex","version":"PCI:0x1028|USB:0x1"}]]}`, dell, yes},
		{"other vendor", `{"any":[[{"kind":"firmware","of":"vendor-id","compare":"eq","version":"PCI:0x17AA"}]]}`, dell, no},
		{"vendor not known", `{"any":[[{"kind":"firmware","of":"vendor-id","compare":"eq","version":"PCI:0x17AA"}]]}`, Firmware{Version: "1"}, unknown},
		{"computer", `{"any":[[{"kind":"hardware","of":"bbbb-2|aaaa-1"}]]}`, dell, yes},
		{"other computer", `{"any":[[{"kind":"hardware","of":"bbbb-2"}]]}`, dell, no},
		{"excluded computer", `{"any":[[{"kind":"not_hardware","of":"aaaa-1"}]]}`, dell, no},
		{"all of one set", `{"any":[[{"kind":"hardware","of":"aaaa-1"},{"kind":"hardware","of":"bbbb-2"}]]}`, dell, no},
		{"any of the sets", `{"any":[[{"kind":"hardware","of":"bbbb-2"}],[{"kind":"hardware","of":"aaaa-1"}]]}`, dell, yes},
		{"a refusal beats what is not known", `{"any":[[{"kind":"firmware","of":"bootloader"},{"kind":"hardware","of":"bbbb-2"}]]}`, dell, no},
		{"another device", `{"any":[[{"kind":"firmware","of":"84a777b5","compare":"ge","version":"1"}]]}`, dell, unknown},
		{"needs a newer version first", `{"any":[[{"kind":"firmware","compare":"ge","version":"1.9.0"}]]}`, dell, yes},
		{"product line by version", `{"any":[[{"kind":"firmware","compare":"glob","version":"1.*"}]]}`, dell, yes},
		{"other product line by version", `{"any":[[{"kind":"firmware","compare":"le","version":"1.4.0"}]]}`, dell, no},
		{"branch", `{"any":[[{"kind":"branch","of":"coreboot"}]]}`, dell, no},
		{"device on the branch", `{"any":[[{"kind":"branch","of":"coreboot"}]]}`, onBranch, yes},
		{"device on a branch, normal release", `{}`, onBranch, no},
		{"not readable", `{"any":`, dell, unknown},
		{"new kind of condition", `{"any":[[{"kind":"moon","of":"full"}]]}`, dell, unknown},
	} {
		if got := releaseFor([]byte(c.req), c.fw); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestNewestFirmware(t *testing.T) {
	rel := func(v string, req []byte) FirmwareRelease {
		return FirmwareRelease{Version: v, Format: "triplet", requirements: req}
	}
	dell := []string{"PCI:0x1028"}
	for _, c := range []struct {
		name     string
		fw       Firmware
		releases []FirmwareRelease
		newest   string
		newer    bool
	}{
		{"older", Firmware{Version: "1.2.0"}, []FirmwareRelease{rel("1.3.0", nil), rel("1.10.0", nil), rel("1.9.0", nil)}, "1.10.0", true},
		{"up to date", Firmware{Version: "1.10.0"}, []FirmwareRelease{rel("1.3.0", nil), rel("1.10.0", nil)}, "1.10.0", false},
		{"ahead of the catalogue", Firmware{Version: "2.0.0"}, []FirmwareRelease{rel("1.3.0", nil)}, "1.3.0", false},
		{"not in the catalogue", Firmware{Version: "2.0.0"}, nil, "", false},
		{"another vendor's is newer", Firmware{Version: "1.0.0", VendorIDs: []string{"PCI:0x15B7"}}, []FirmwareRelease{rel("2.0.0", vendorRule)}, "", false},
		{"vendor not known", Firmware{Version: "1.0.0"}, []FirmwareRelease{rel("2.0.0", vendorRule)}, "", false},
		{"its vendor's", Firmware{Version: "1.0.0", VendorIDs: dell}, []FirmwareRelease{rel("2.0.0", vendorRule)}, "2.0.0", true},
		{"no order", Firmware{Version: "51730A10"}, []FirmwareRelease{{Version: "51730A20", Format: "plain"}}, "", false},
		// A ThinkPad's BIOS 1.35 in the UEFI's own table.
		{"raw number, older", Firmware{Version: "65571", Format: "uint32"}, []FirmwareRelease{rel("0.1.36", nil), rel("0.1.40", nil)}, "0.1.40", true},
		{"raw number, up to date", Firmware{Version: "65571", Format: "uint32"}, []FirmwareRelease{rel("0.1.35", nil)}, "0.1.35", false},
		{"raw number in another shape", Firmware{Version: "75776", Format: "uint32"}, []FirmwareRelease{{Version: "1.41.0", Format: "quad"}}, "", false},
		{"raw number, format not known", Firmware{Version: "75776", Format: "uint32"}, []FirmwareRelease{{Version: "1.41.0"}}, "", false},
		{"two formats", Firmware{Version: "1.2.0", Format: "quad"}, []FirmwareRelease{rel("1.3.0", nil)}, "", false},
		{"no version", Firmware{}, []FirmwareRelease{rel("2.0.0", nil)}, "", false},
	} {
		c.fw.GUIDs = []string{"a"}
		got, newer, err := NewestFirmware(context.Background(), &firmwareQuerier{releases: c.releases}, c.fw)
		if err != nil {
			t.Fatal(err)
		}
		v := ""
		if got != nil {
			v = got.Version
		}
		if v != c.newest || newer != c.newer {
			t.Errorf("%s: got %q newer %t, want %q %t", c.name, v, newer, c.newest, c.newer)
		}
	}
}
