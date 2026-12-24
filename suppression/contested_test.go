package suppression

import (
	"testing"

	"github.com/Vulnetix/vdb-cyclonedx/vexrules"
)

// contestedIn is how many not_affected claims of a document give way.
func contestedIn(t *testing.T, doc string) int {
	t.Helper()
	d, err := vexrules.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	open, n := openStatements(d, 100), 0
	for _, s := range d.Statements {
		_, dropped := open.uncontested(s, 100)
		n += dropped
	}
	return n
}

func cdxVuln(id, state, reference string) string {
	refs := ""
	if reference != "" {
		refs = `"references":[{"id":"` + reference + `"}],`
	}
	return `{"id":"` + id + `",` + refs + `"analysis":{"state":"` + state + `"},"affects":[{"ref":"pkg:deb/debian/openssl@3.0.1"}]}`
}

// One claim contests another only when both are about the same vulnerability.
// A security advisory lists many CVEs, so sharing one is not enough.
func TestContestedNeedsTheSameVulnerability(t *testing.T) {
	const dsa, ghsa = "DSA-6000-1", "GHSA-aaaa-bbbb-cccc"
	cases := []struct {
		name        string
		claim, open string
		want        int
	}{
		{"two CVEs of one advisory", cdxVuln("CVE-2026-1", "false_positive", dsa), cdxVuln("CVE-2026-2", "in_triage", dsa), 0},
		{"one CVE with one advisory", cdxVuln("CVE-2026-1", "false_positive", dsa), cdxVuln("cve-2026-1", "in_triage", dsa), 1},
		{"the open statement uses the alias", cdxVuln("CVE-2026-1", "false_positive", ghsa), cdxVuln(ghsa, "in_triage", ""), 1},
		{"the claim uses the alias", cdxVuln(ghsa, "false_positive", ""), cdxVuln("CVE-2026-1", "in_triage", ghsa), 1},
		{"both name the CVE as an alias", cdxVuln(ghsa, "false_positive", "CVE-2026-1"), cdxVuln("PYSEC-2026-1", "in_triage", "CVE-2026-1"), 1},
		{"an alias is another CVE", cdxVuln("CVE-2026-1", "false_positive", "CVE-2026-2"), cdxVuln("CVE-2026-2", "in_triage", ""), 0},
		{"nothing shared", cdxVuln("CVE-2026-1", "false_positive", ghsa), cdxVuln("GHSA-dddd-eeee-ffff", "in_triage", ""), 0},
	}
	for _, c := range cases {
		doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","vulnerabilities":[` + c.claim + `,` + c.open + `]}`
		if got := contestedIn(t, doc); got != c.want {
			t.Errorf("%s: contested = %d, want %d", c.name, got, c.want)
		}
	}
}

// A GHSA whose CVE alias differs is another vulnerability, also when both name
// the same advisory.
func TestContestedComparesCVEAliases(t *testing.T) {
	a := vulnIDs{"ghsa-1", "cve-2026-1", "dsa-1"}
	if a.same(vulnIDs{"ghsa-2", "cve-2026-2", "dsa-1"}) {
		t.Error("two CVE aliases under one advisory must differ")
	}
	if !a.same(vulnIDs{"ghsa-2", "dsa-1"}) {
		t.Error("without a CVE on both sides the shared advisory counts")
	}
}
