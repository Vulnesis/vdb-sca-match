// Package spdx reads the packages of an SPDX 2 JSON document. The synchronous
// scan in vdb-api and the upload consumer both read SPDX through it, so one
// document gives the same packages on either route.
package spdx

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrUnsupported is returned for a document that is not SPDX 2 JSON.
var ErrUnsupported = errors.New("not an SPDX 2.2 or 2.3 JSON document")

// Document is what the scanners need of an SPDX document.
type Document struct {
	Version string // "SPDX-2.3"
	Name    string
	// Root is the id of the package the document describes, when it describes
	// exactly one that it also lists.
	Root     string
	Packages []Package
	// DependsOn maps a package id to the ids of the packages it depends on.
	DependsOn map[string][]string
	// Tool is the first creator given as a tool, such as "syft-1.0".
	Tool string
}

// Package is one package of the document.
type Package struct {
	ID       string
	Name     string
	Version  string
	Purl     string
	License  string // declared licence, or the concluded one
	Supplier string
}

const documentID = "SPDXRef-DOCUMENT"

type document struct {
	SpdxVersion  string `json:"spdxVersion"`
	Name         string `json:"name"`
	CreationInfo struct {
		Creators []string `json:"creators"`
	} `json:"creationInfo"`
	DocumentDescribes []string `json:"documentDescribes"`
	Packages          []struct {
		SPDXID           string `json:"SPDXID"`
		Name             string `json:"name"`
		VersionInfo      string `json:"versionInfo"`
		LicenseDeclared  string `json:"licenseDeclared"`
		LicenseConcluded string `json:"licenseConcluded"`
		Supplier         string `json:"supplier"`
		ExternalRefs     []struct {
			ReferenceType    string `json:"referenceType"`
			ReferenceLocator string `json:"referenceLocator"`
		} `json:"externalRefs"`
	} `json:"packages"`
	Relationships []struct {
		Element string `json:"spdxElementId"`
		Type    string `json:"relationshipType"`
		Related string `json:"relatedSpdxElement"`
	} `json:"relationships"`
}

// Parse reads an SPDX 2 JSON document. A document in another format or
// version gives ErrUnsupported.
func Parse(data []byte) (*Document, error) {
	var in document
	if err := json.Unmarshal(data, &in); err != nil {
		return nil, fmt.Errorf("invalid SPDX document: %w", err)
	}
	if !strings.HasPrefix(in.SpdxVersion, "SPDX-2.") {
		return nil, ErrUnsupported
	}
	out := &Document{Version: in.SpdxVersion, Name: in.Name, DependsOn: map[string][]string{}}
	for _, c := range in.CreationInfo.Creators {
		if tool, ok := strings.CutPrefix(c, "Tool:"); ok {
			out.Tool = strings.TrimSpace(tool)
			break
		}
	}
	known := make(map[string]bool, len(in.Packages))
	for _, p := range in.Packages {
		pkg := Package{
			ID: p.SPDXID, Name: p.Name, Version: value(p.VersionInfo),
			License: value(p.LicenseDeclared), Supplier: party(p.Supplier),
		}
		if pkg.License == "" {
			pkg.License = value(p.LicenseConcluded)
		}
		for _, ref := range p.ExternalRefs {
			if ref.ReferenceType == "purl" {
				pkg.Purl = strings.TrimSpace(ref.ReferenceLocator)
				break
			}
		}
		known[pkg.ID] = true
		out.Packages = append(out.Packages, pkg)
	}

	described := slices.Clone(in.DocumentDescribes)
	seen := map[[2]string]bool{}
	depends := func(from, to string) {
		if edge := [2]string{from, to}; known[from] && known[to] && from != to && !seen[edge] {
			seen[edge] = true
			out.DependsOn[from] = append(out.DependsOn[from], to)
		}
	}
	for _, r := range in.Relationships {
		switch t := strings.ToUpper(r.Type); {
		case t == "DESCRIBES" && r.Element == documentID:
			described = append(described, r.Related)
		case t == "DESCRIBED_BY" && r.Related == documentID:
			described = append(described, r.Element)
		case t == "DEPENDS_ON":
			depends(r.Element, r.Related)
		// DEPENDENCY_OF, and DEV_, BUILD_, RUNTIME_ and the like. A relation
		// that only says one package contains another is not a dependency.
		case strings.HasSuffix(t, "DEPENDENCY_OF"):
			depends(r.Related, r.Element)
		}
	}
	slices.Sort(described)
	described = slices.Compact(described)
	if len(described) == 1 && known[described[0]] {
		out.Root = described[0]
	}

	return out, nil
}

// value drops the two words SPDX uses for a field without a value.
func value(s string) string {
	s = strings.TrimSpace(s)
	if s == "NOASSERTION" || s == "NONE" {
		return ""
	}

	return s
}

// party drops the kind in front of a name: "Organization: Example".
func party(s string) string {
	s = value(s)
	for _, kind := range []string{"Organization:", "Person:"} {
		if rest, ok := strings.CutPrefix(s, kind); ok {
			return strings.TrimSpace(rest)
		}
	}

	return s
}
