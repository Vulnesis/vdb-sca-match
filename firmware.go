package match

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/Vulnesis/vdb-sca-match/version"
)

// Firmware is one installed firmware, as a hardware bill of materials lists it.
type Firmware struct {
	// Version is the version as the LVFS catalogue writes it.
	Version string
	// AdvisoryVersions is the same version as the vendor writes it, which is what
	// advisories use. They can differ: a ThinkPad's BIOS is 0.1.35 in LVFS, and
	// 1.35 or R2FET55W at Lenovo. Empty means that Version is the vendor's too.
	// version.BIOSVersions reads them from the text a BIOS reports.
	AdvisoryVersions []string
	// Format is the LVFS version format, "" when not known, or version.FormatRaw
	// when Version is the number the computer's UEFI reports.
	Format string
	// GUIDs are the hardware identifiers LVFS lists releases under.
	GUIDs []string
	// VendorIDs ("USB:0x17EF"), HardwareIDs (the GUIDs of the computer) and
	// Branch decide which of the releases under a GUID are for this device.
	VendorIDs   []string
	HardwareIDs []string
	Branch      string
	// Products are the names advisories use for this hardware, beside those that
	// are linked to its GUIDs in the database.
	Products []FirmwareName
}

// FirmwareName is a vendor and product as an advisory writes them.
type FirmwareName struct{ Vendor, Product string }

// FirmwareResult is what is known about one firmware. Undecided lists the
// advisories that name the product and whose versions cannot be compared with
// the installed one. They are no finding, and the firmware is not clean either.
type FirmwareResult struct {
	Matches   []Match
	Undecided []string
	// Known is false when no release and no advisory names this hardware: the
	// firmware was not checked.
	Known bool
}

// MatchFirmware finds the vulnerabilities of one installed firmware. Unlike
// matchCPE it never matches on a product name alone: a CVE counts only when an
// advisory's version range, or a vendor release that fixes it, decides that the
// installed version is affected. VARIoT names devices and no versions, so its
// rows alone end as undecided, and the range comes from NVD, cve.org or LVFS.
func MatchFirmware(ctx context.Context, q Querier, fw Firmware) (FirmwareResult, error) {
	var res FirmwareResult
	if strings.TrimSpace(fw.Version) == "" && len(fw.AdvisoryVersions) == 0 {
		return res, nil
	}
	found := map[string]Match{}
	cleared := map[string]bool{}
	undecided := map[string]bool{}

	releases, err := firmwareReleases(ctx, q, fw.GUIDs)
	if err != nil {
		return res, fmt.Errorf("firmware releases: %w", err)
	}
	linked, err := firmwareProducts(ctx, q, fw.GUIDs)
	if err != nil {
		return res, fmt.Errorf("firmware products: %w", err)
	}
	facts, err := firmwareFacts(ctx, q, slices.Concat(fw.Products, linked))
	if err != nil {
		return res, fmt.Errorf("firmware advisories: %w", err)
	}
	releases = slices.DeleteFunc(releases, func(r FirmwareRelease) bool { return releaseFor(r.requirements, fw.as(r)) == no })
	res.Known = len(releases) > 0 || len(facts) > 0

	// The vendor's own word comes first: it clears a CVE too.
	decideByReleases(fw, releases, found, cleared, undecided)
	for _, f := range facts {
		if cleared[f.cve] {
			continue
		}
		affected, rng, decided := f.affects(fw)
		switch {
		case !decided:
			undecided[f.cve] = true
		case affected:
			if _, ok := found[f.cve]; !ok {
				found[f.cve] = Match{CveID: f.cve, Source: f.source, Method: "firmware-range", VulnerableRange: rng}
			}
		}
	}

	for _, m := range found {
		res.Matches = append(res.Matches, m)
	}
	sort.Slice(res.Matches, func(i, j int) bool { return res.Matches[i].CveID < res.Matches[j].CveID })
	for id := range undecided {
		if _, ok := found[id]; !ok && !cleared[id] {
			res.Undecided = append(res.Undecided, id)
		}
	}
	sort.Strings(res.Undecided)

	return res, nil
}

func firmwareReleases(ctx context.Context, q Querier, guids []string) ([]FirmwareRelease, error) {
	ids := lowerAll(guids)
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := q.Query(ctx, `
		SELECT name, vendor, version, "versionFormat", urgency, COALESCE("detailsUrl", ''),
		       "fixesCves", COALESCE("releasedAt", 0), requirements
		  FROM "FirmwareRelease"
		 WHERE guid = ANY($1) AND remote = 'stable' AND "withdrawnAt" IS NULL`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FirmwareRelease
	for rows.Next() {
		var r FirmwareRelease
		if err := rows.Scan(&r.Name, &r.Vendor, &r.Version, &r.Format, &r.Urgency, &r.DetailsURL,
			&r.FixesCVEs, &r.ReleasedAt, &r.requirements); err != nil {
			return nil, err
		}
		out = append(out, r)
	}

	return out, rows.Err()
}

// decideByReleases reads which release fixes a CVE. The installed firmware has
// the fix when any fixing release is not newer than it, and lacks it when every
// fixing release is newer. A release that may be for another device decides nothing.
func decideByReleases(fw Firmware, releases []FirmwareRelease, found map[string]Match, cleared, undecided map[string]bool) {
	type state struct {
		fixed, unknown bool
		first          string
	}
	by := map[string]*state{}
	for _, r := range releases {
		have := fw.as(r)
		cmp, ok := version.CompareFirmware(have.Format, have.Version, r.Version)
		ok = ok && releaseFor(r.requirements, have) == yes
		for _, id := range r.FixesCVEs {
			id = strings.ToUpper(strings.TrimSpace(id))
			if id == "" {
				continue
			}
			s := by[id]
			if s == nil {
				s = &state{}
				by[id] = s
			}
			switch {
			case !ok:
				s.unknown = true
			case cmp >= 0:
				s.fixed = true
			case s.first == "":
				s.first = r.Version
			default:
				if c, ok := version.CompareFirmware(have.Format, r.Version, s.first); ok && c < 0 {
					s.first = r.Version
				}
			}
		}
	}
	for id, s := range by {
		switch {
		case s.fixed:
			cleared[id] = true
		case s.unknown:
			undecided[id] = true
		default:
			found[id] = Match{CveID: id, Source: "lvfs", Method: "firmware-release", VulnerableRange: "< " + s.first}
		}
	}
}

type firmwareFact struct {
	cve, source, version, status, lessThan, lessThanOrEqual string
}

// firmwareFacts reads what advisories state about the named products. Names are
// compared exactly, in the spellings sources use, so the product index serves it.
func firmwareFacts(ctx context.Context, q Querier, names []FirmwareName) ([]firmwareFact, error) {
	vendors, products := firmwareSpellings(names)
	if len(products) == 0 {
		return nil, nil
	}
	rows, err := q.Query(ctx, `
		SELECT a."cveId", a.source, COALESCE(v.version, ''), COALESCE(v.status, ''),
		       COALESCE(v."lessThan", ''), COALESCE(v."lessThanOrEqual", '')
		  FROM unnest($1::text[], $2::text[]) AS n(vendor, product)
		  JOIN "CVEAffected" a ON a.product = n.product AND lower(a.vendor) = n.vendor
		  JOIN "CVEMetadata" m ON m."cveId" = a."cveId" AND m.source = a.source
		  LEFT JOIN "CVEAffectedVersion" v ON v."affectedId" = a.uuid
		 WHERE UPPER(COALESCE(m.state, 'PUBLISHED')) NOT IN ('REJECTED', 'WITHDRAWN')`, vendors, products)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []firmwareFact
	for rows.Next() {
		var f firmwareFact
		if err := rows.Scan(&f.cve, &f.source, &f.version, &f.status, &f.lessThan, &f.lessThanOrEqual); err != nil {
			return nil, err
		}
		out = append(out, f)
	}

	return out, rows.Err()
}

// firmwareSpellings gives each name as two arrays of the same length: the vendor
// in lower case, and the product as written, in lower case and as a CPE writes
// it ("GS1900-10HP" is "gs1900-10hp_firmware" in NVD).
func firmwareSpellings(names []FirmwareName) (vendors, products []string) {
	seen := map[[2]string]bool{}
	for _, n := range names {
		p := strings.TrimSpace(n.Product)
		vendor := strings.ToLower(strings.TrimSpace(n.Vendor))
		if p == "" || vendor == "" {
			continue
		}
		low := strings.ToLower(p)
		cpe := strings.ReplaceAll(low, " ", "_")
		base := strings.TrimSuffix(strings.TrimSuffix(cpe, "_firmware"), " firmware")
		for _, v := range []string{vendor, strings.ReplaceAll(vendor, " ", "_")} {
			for _, s := range []string{p, low, cpe, base + "_firmware"} {
				k := [2]string{v, s}
				if !seen[k] {
					seen[k] = true
					vendors, products = append(vendors, v), append(products, s)
				}
			}
		}
	}

	return vendors, products
}

// affects reads one version statement with each of the vendor's spellings of the
// installed version, and takes the first that decides.
func (f firmwareFact) affects(fw Firmware) (affected bool, rng string, decided bool) {
	spellings, format := fw.AdvisoryVersions, ""
	if len(spellings) == 0 {
		// An advisory never writes the raw number, and "35" is below "1.40".
		if strings.EqualFold(fw.Format, version.FormatRaw) {
			return false, "", false
		}
		spellings, format = []string{fw.Version}, fw.Format
	}
	for _, v := range spellings {
		if affected, rng, decided = f.holds(format, v); decided {
			return affected, rng, true
		}
	}

	return false, "", false
}

// holds reads the statement for one version. decided is false for a product named
// without a version, for "all versions" without an end, and for versions that
// cannot be ordered against the installed one.
func (f firmwareFact) holds(format, installed string) (affected bool, rng string, decided bool) {
	if f.status != "" && !strings.EqualFold(f.status, "affected") {
		// "unaffected" and "unknown" rows never make a finding.
		return false, "", !strings.EqualFold(f.status, "unknown")
	}
	end, inclusive := f.lessThan, false
	if end == "" {
		end, inclusive = f.lessThanOrEqual, true
	}
	if end == "" {
		if f.version == "" || version.IsFullWildcard(f.version) {
			return false, "", false
		}
		c, ok := version.CompareFirmware(format, installed, f.version)

		return ok && c == 0, "= " + f.version, ok
	}
	c, ok := version.CompareFirmware(format, installed, end)
	if !ok {
		return false, "", false
	}
	if c > 0 || (c == 0 && !inclusive) {
		return false, "", true
	}
	sign := "< "
	if inclusive {
		sign = "<= "
	}
	if start := f.version; start != "" && start != "0" && !version.IsFullWildcard(start) {
		c, ok := version.CompareFirmware(format, installed, start)
		if !ok {
			return false, "", false
		}

		return c >= 0, ">= " + start + ", " + sign + end, true
	}

	return true, sign + end, true
}

func lowerAll(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			out = append(out, s)
		}
	}

	return out
}
