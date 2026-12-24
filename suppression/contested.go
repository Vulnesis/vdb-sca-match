package suppression

import (
	"strings"

	"github.com/Vulnetix/vdb-cyclonedx/vexrules"
)

// openStatement is one statement of a document that keeps a finding open:
// affected (without a won't fix, which is a rule of its own) or
// under_investigation.
type openStatement struct {
	ids   map[string]bool // the vulnerability id and its aliases, lowercased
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

func statementIDs(s vexrules.Statement) map[string]bool {
	ids := map[string]bool{strings.ToLower(s.VulnID): true}
	for _, a := range s.Aliases {
		ids[strings.ToLower(a)] = true
	}
	return ids
}

// contests reports whether an open statement that is not older than ts speaks
// about the same vulnerability and package. A claim about every package (base
// "") is contested by any of them, because a rule cannot leave one package out.
// A claim about one package stands against an open statement about all of them:
// it is the more specific of the two.
func (o openSet) contests(ids map[string]bool, base string, ts int64) bool {
	for _, x := range o {
		if x.ts < ts || (base != "" && !x.bases[base]) {
			continue
		}
		for id := range ids {
			if x.ids[id] {
				return true
			}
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
