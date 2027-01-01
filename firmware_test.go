package match

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// firmwareQuerier answers MatchFirmware's two reads and keeps their arguments.
type firmwareQuerier struct {
	releases []FirmwareRelease
	facts    []firmwareFact
	linked   [][]any
	asked    [][]any
}

func (q *firmwareQuerier) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	q.asked = append(q.asked, args)
	if strings.Contains(sql, `FROM "FirmwareRelease"`) {
		return &releaseRows{releases: q.releases}, nil
	}
	if strings.Contains(sql, `FROM "FirmwareProduct"`) {
		return &fakeRows{rows: q.linked}, nil
	}
	rows := &fakeRows{}
	for _, f := range q.facts {
		rows.rows = append(rows.rows, []any{f.cve, f.source, f.version, f.status, f.lessThan, f.lessThanOrEqual})
	}

	return rows, nil
}

func (q *firmwareQuerier) QueryRow(context.Context, string, ...any) pgx.Row { return errRow{} }

// releaseRows is fakeRows with the list column of FirmwareRelease.
type releaseRows struct {
	fakeRows
	releases []FirmwareRelease
	n        int
}

func (r *releaseRows) Next() bool { r.n++; return r.n <= len(r.releases) }

func (r *releaseRows) Scan(dest ...any) error {
	rel := r.releases[r.n-1]
	for i, v := range []string{rel.Name, rel.Vendor, rel.Version, rel.Format, rel.Urgency, rel.DetailsURL} {
		*dest[i].(*string) = v
	}
	*dest[6].(*[]string), *dest[7].(*int64), *dest[8].(*[]byte) = rel.FixesCVEs, rel.ReleasedAt, rel.requirements

	return nil
}

var vendorRule = []byte(`{"any":[[{"kind":"firmware","of":"vendor-id","compare":"regex","version":"PCI:0x1028|PCI:0x1344"}]]}`)

func TestMatchFirmware(t *testing.T) {
	type fact = firmwareFact
	for _, c := range []struct {
		name               string
		fw                 Firmware
		releases           []FirmwareRelease
		facts              []fact
		matches, undecided []string
		known              bool
	}{
		{name: "older than the fix, newer than nothing", fw: Firmware{Version: "1.2.0"},
			releases: []FirmwareRelease{{Version: "1.3.0", Format: "triplet", FixesCVEs: []string{"CVE-1"}}}, matches: []string{"CVE-1"}, known: true},
		{name: "fixed in an earlier release and listed again later", fw: Firmware{Version: "1.3.0"},
			releases: []FirmwareRelease{{Version: "1.3.0", Format: "triplet", FixesCVEs: []string{"CVE-1"}}, {Version: "1.4.0", Format: "triplet", FixesCVEs: []string{"CVE-1"}}}, known: true},
		{name: "the vendor's release clears an advisory range", fw: Firmware{Version: "1.3.0"},
			releases: []FirmwareRelease{{Version: "1.3.0", Format: "triplet", FixesCVEs: []string{"CVE-1"}}},
			facts:    []fact{{cve: "CVE-1", source: "nist-nvd", status: "affected", lessThan: "9"}}, known: true},
		{name: "ranges", fw: Firmware{Version: "2.5"}, known: true, facts: []fact{
			{cve: "CVE-in", status: "affected", version: "2.0", lessThan: "2.6"},
			{cve: "CVE-at-end", status: "affected", version: "0", lessThan: "2.5"},
			{cve: "CVE-at-end-inclusive", status: "affected", version: "0", lessThanOrEqual: "2.5"},
			{cve: "CVE-before-start", status: "affected", version: "2.6", lessThan: "3"},
			{cve: "CVE-exact", status: "affected", version: "2.5"},
			{cve: "CVE-other", status: "affected", version: "2.4"},
			{cve: "CVE-unaffected", status: "unaffected", version: "2.5"},
		}, matches: []string{"CVE-at-end-inclusive", "CVE-exact", "CVE-in"}},
		{name: "VARIoT names a device without a version", fw: Firmware{Version: "2.5"}, known: true,
			facts: []fact{{cve: "CVE-v", source: "variot"}}, undecided: []string{"CVE-v"}},
		{name: "every version, without an end, is not a decision", fw: Firmware{Version: "2.5"}, known: true,
			facts: []fact{{cve: "CVE-all", status: "affected", version: "*"}}, undecided: []string{"CVE-all"}},
		{name: "vendor codes cannot be ordered", fw: Firmware{Version: "N3HET75W"}, known: true,
			facts: []fact{{cve: "CVE-c", status: "affected", lessThan: "N3HET80W"}}, undecided: []string{"CVE-c"}},
		{name: "one source decides what another leaves open", fw: Firmware{Version: "2.5"}, known: true, facts: []fact{
			{cve: "CVE-v", source: "variot"}, {cve: "CVE-v", source: "nist-nvd", status: "affected", lessThan: "3"},
		}, matches: []string{"CVE-v"}},
		{name: "LVFS and the vendor write the version differently", fw: Firmware{Version: "0.1.35", AdvisoryVersions: []string{"1.35", "R2FET55W"}},
			releases: []FirmwareRelease{{Version: "0.1.36", Format: "triplet", FixesCVEs: []string{"CVE-1"}}},
			facts: []fact{
				{cve: "CVE-old", status: "affected", lessThan: "1.30"}, {cve: "CVE-new", status: "affected", lessThan: "1.40"},
				{cve: "CVE-code", status: "affected", lessThan: "r2fet60w"},
			}, matches: []string{"CVE-1", "CVE-new"}, undecided: []string{"CVE-code"}, known: true},
		{name: "another vendor's release under the same GUID", fw: Firmware{Version: "1.0.0", VendorIDs: []string{"PCI:0x15B7"}},
			releases: []FirmwareRelease{{Version: "2.0.0", Format: "triplet", FixesCVEs: []string{"CVE-1"}, requirements: vendorRule}}},
		{name: "a release that may be another vendor's", fw: Firmware{Version: "1.0.0"},
			releases:  []FirmwareRelease{{Version: "2.0.0", Format: "triplet", FixesCVEs: []string{"CVE-1"}, requirements: vendorRule}},
			undecided: []string{"CVE-1"}, known: true},
		{name: "a fix that may be another vendor's clears nothing", fw: Firmware{Version: "3.0.0"}, known: true,
			releases: []FirmwareRelease{{Version: "2.0.0", Format: "triplet", FixesCVEs: []string{"CVE-1"}, requirements: vendorRule}},
			facts:    []fact{{cve: "CVE-1", status: "affected", lessThan: "9"}}, matches: []string{"CVE-1"}},
		{name: "a raw number is not read by advisories", fw: Firmware{Version: "65571", Format: "uint32"}, known: true,
			releases: []FirmwareRelease{{Version: "0.1.36", Format: "triplet", FixesCVEs: []string{"CVE-1"}}},
			facts:    []fact{{cve: "CVE-2", status: "affected", lessThan: "99999"}}, matches: []string{"CVE-1"}, undecided: []string{"CVE-2"}},
		{name: "a fix in another format decides nothing", fw: Firmware{Version: "3.0.0", Format: "quad"}, known: true,
			releases: []FirmwareRelease{{Version: "2.0.0", Format: "triplet", FixesCVEs: []string{"CVE-1"}}}, undecided: []string{"CVE-1"}},
		{name: "hardware nobody names was not checked", fw: Firmware{Version: "2.5"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.fw.GUIDs = []string{"ABC"}
			c.fw.Products = []FirmwareName{{"Zyxel", "GS1900-10HP"}}
			q := &firmwareQuerier{releases: c.releases, facts: c.facts}
			got, err := MatchFirmware(context.Background(), q, c.fw)
			if err != nil {
				t.Fatal(err)
			}
			if guids := q.asked[0][0].([]string); len(guids) != 1 || guids[0] != "abc" {
				t.Errorf("asked for GUIDs %v, want them in lower case", guids)
			}
			var ids []string
			for _, m := range got.Matches {
				ids = append(ids, m.CveID)
				if m.VulnerableRange == "" || m.Method == "" {
					t.Errorf("%s has no range or method: %+v", m.CveID, m)
				}
			}
			if !equalStrings(ids, c.matches) || !equalStrings(got.Undecided, c.undecided) || got.Known != c.known {
				t.Errorf("got matches %v undecided %v known %t; want %v %v %t", ids, got.Undecided, got.Known, c.matches, c.undecided, c.known)
			}
		})
	}
}

func TestMatchFirmwareWithoutAVersionAsksNothing(t *testing.T) {
	q := &firmwareQuerier{}
	got, err := MatchFirmware(context.Background(), q, Firmware{GUIDs: []string{"a"}})
	if err != nil || got.Known || len(got.Matches) != 0 || len(q.asked) != 0 {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestFirmwareSpellings(t *testing.T) {
	vendors, products := firmwareSpellings([]FirmwareName{{"Zyxel", "GS1900-10HP"}, {"", "x"}, {"x", ""}})
	if len(vendors) != len(products) {
		t.Fatalf("%d vendors, %d products", len(vendors), len(products))
	}
	want := map[string]bool{"GS1900-10HP": true, "gs1900-10hp": true, "gs1900-10hp_firmware": true}
	for i, p := range products {
		if !want[p] || vendors[i] != "zyxel" {
			t.Errorf("unexpected %s %s", vendors[i], p)
		}
		delete(want, p)
	}
	if len(want) != 0 {
		t.Errorf("missing %v", want)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

// The product names linked to a GUID are asked for beside the device's own.
func TestMatchFirmwareUsesLinkedProducts(t *testing.T) {
	q := &firmwareQuerier{linked: [][]any{{"dell", "precision_5510_firmware"}}}
	if _, err := MatchFirmware(context.Background(), q, Firmware{Version: "1", GUIDs: []string{"a"}, Products: []FirmwareName{{"Dell", "XPS 15 9550"}}}); err != nil {
		t.Fatal(err)
	}
	products := strings.Join(q.asked[len(q.asked)-1][1].([]string), " ")
	for _, want := range []string{"precision_5510_firmware", "xps_15_9550_firmware"} {
		if !strings.Contains(products, want) {
			t.Errorf("%s was not asked for: %s", want, products)
		}
	}
}
