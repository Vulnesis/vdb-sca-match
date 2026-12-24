package suppression

import (
	"slices"
	"strings"

	"github.com/Vulnetix/vdb-cyclonedx/vexrules"
)

// openStatement is one statement of a document that keeps a finding open:
// affected (without a won't fix, which is a rule of its own) or
// under_investigation.
type openStatement struct {
	ids   vulnIDs         // the vulnerability id and its aliases
	bases map[string]bool // the packages it names, "" when it names none
	ts    int64
}

type openSet []openStatement

// openStatements collects the statements of doc that keep a finding open.
func openStatements(doc *vexrules.Document, docTS int64) openSet {
	var out openSet
	for _, s := range doc.Statements {
		switch {
		case s.VulnID == "":
			continue
		case s.Status == vexrules.StatusUnderInvestigation:
		case s.Status == vexrules.StatusAffected && !vexrules.Classify(s).Rule:
		default:
			continue
		}
		o := openStatement{ids: statementIDs(s), bases: map[string]bool{}, ts: docTS}
		if !s.Timestamp.IsZero() {
			o.ts = s.Timestamp.Unix()
		}
		for _, base := range statementKeys(s, "") {
			o.bases[base] = true
		}
		out = append(out, o)
	}
	return out
}

// vulnIDs are the names one statement gives its vulnerability, lowercased. The
// first is its own id, the others are aliases.
type vulnIDs []string

func statementIDs(s vexrules.Statement) vulnIDs {
	ids := vulnIDs{strings.ToLower(s.VulnID)}
	for _, a := range s.Aliases {
		ids = append(ids, strings.ToLower(a))
	}
	return ids
}

// same reports whether two statements are about one vulnerability. A vendor
// advisory (DSA, RHSA) covers many, so a shared one proves nothing where both
// sides also name CVEs: then their own CVE ids must be equal, or, when only an
// alias is a CVE, a CVE must be shared. Without a CVE on both sides any shared
// id counts.
func (v vulnIDs) same(o vulnIDs) bool {
	if isCVE(v[0]) && isCVE(o[0]) {
		return v[0] == o[0]
	}
	bothCVE := slices.ContainsFunc(v, isCVE) && slices.ContainsFunc(o, isCVE)
	return slices.ContainsFunc(v, func(id string) bool {
		return slices.Contains(o, id) && (!bothCVE || isCVE(id))
	})
}

func isCVE(id string) bool { return strings.HasPrefix(id, "cve-") }

// contests reports whether an open statement that is not older than ts speaks
// about the same vulnerability and package. A claim about every package (base
// "") is contested by any of them, because a rule cannot leave one package out.
// A claim about one package stands against an open statement about all of them:
// it is the more specific of the two.
func (o openSet) contests(ids vulnIDs, base string, ts int64) bool {
	for _, x := range o {
		if x.ts < ts || (base != "" && !x.bases[base]) {
			continue
		}
		if x.ids.same(ids) {
			return true
		}
	}
	return false
}

// uncontested narrows a not_affected statement to the packages no open
// statement of the same document contests, and returns how many it dropped.
// When it drops nothing it returns s as it is.
func (o openSet) uncontested(s vexrules.Statement, ts int64) (vexrules.Statement, int) {
	if len(o) == 0 || s.Status != vexrules.StatusNotAffected {
		return s, 0
	}
	ids := statementIDs(s)
	var kept []vexrules.Product
	dropped := 0
	for _, base := range statementKeys(s, "") {
		if o.contests(ids, base, ts) {
			dropped++
			continue
		}
		kept = append(kept, vexrules.Product{Purl: base})
	}
	if dropped == 0 {
		return s, 0
	}
	s.Products = kept
	return s, dropped
}
