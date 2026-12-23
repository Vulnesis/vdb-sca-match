package spdx

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

const doc = `{
 "spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","name":"shop",
 "creationInfo":{"creators":["Organization: Example","Tool: syft-1.0"]},
 "packages":[
  {"SPDXID":"SPDXRef-app","name":"shop","versionInfo":"NOASSERTION"},
  {"SPDXID":"SPDXRef-t","name":"@babel/traverse","versionInfo":"7.0.0","licenseDeclared":"NOASSERTION","licenseConcluded":"MIT","supplier":"Organization: Babel",
   "externalRefs":[{"referenceType":"cpe23Type","referenceLocator":"cpe:2.3:a:x"},{"referenceType":"purl","referenceLocator":"pkg:npm/@babel/traverse@7.0.0"}]},
  {"SPDXID":"SPDXRef-d","name":"debug","versionInfo":"4.3.0"}],
 "relationships":[
  {"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-app"},
  {"spdxElementId":"SPDXRef-app","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-t"},
  {"spdxElementId":"SPDXRef-app","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-t"},
  {"spdxElementId":"SPDXRef-d","relationshipType":"RUNTIME_DEPENDENCY_OF","relatedSpdxElement":"SPDXRef-t"},
  {"spdxElementId":"SPDXRef-app","relationshipType":"CONTAINS","relatedSpdxElement":"SPDXRef-d"},
  {"spdxElementId":"SPDXRef-app","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-gone"}]}`

func TestParse(t *testing.T) {
	got, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := &Document{
		Version: "SPDX-2.3", Name: "shop", Root: "SPDXRef-app", Tool: "syft-1.0",
		Packages: []Package{
			{ID: "SPDXRef-app", Name: "shop"},
			{ID: "SPDXRef-t", Name: "@babel/traverse", Version: "7.0.0", Purl: "pkg:npm/@babel/traverse@7.0.0", License: "MIT", Supplier: "Babel"},
			{ID: "SPDXRef-d", Name: "debug", Version: "4.3.0"},
		},
		DependsOn: map[string][]string{"SPDXRef-app": {"SPDXRef-t"}, "SPDXRef-t": {"SPDXRef-d"}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestParseRootNeedsOneListedPackage(t *testing.T) {
	for _, describes := range []string{`["a","b"]`, `["gone"]`, `[]`} {
		d, err := Parse([]byte(`{"spdxVersion":"SPDX-2.2","documentDescribes":` + describes + `,"packages":[{"SPDXID":"a"},{"SPDXID":"b"}]}`))
		if err != nil || d.Root != "" {
			t.Errorf("describes %s: root %q, %v", describes, d.Root, err)
		}
	}
}

func TestParseRefusesOtherFormats(t *testing.T) {
	for _, in := range []string{`{}`, `{"bomFormat":"CycloneDX"}`, `{"@context":"https://spdx.org/rdf/3.0.1/spdx-context.jsonld","@graph":[]}`, `{"spdxVersion":"SPDX-3.0"}`} {
		if _, err := Parse([]byte(in)); !errors.Is(err, ErrUnsupported) {
			t.Errorf("Parse(%s) = %v, want ErrUnsupported", in, err)
		}
	}
	if _, err := Parse([]byte(`<xml/>`)); err == nil || errors.Is(err, ErrUnsupported) {
		t.Errorf("not JSON: %v", err)
	}
}

// Many relations on one package must not take quadratic time: 200,000 of them took half a minute
// when each was looked up in the list.
func TestParseManyRelationsOnOnePackage(t *testing.T) {
	const n = 200_000
	var packages, relations strings.Builder
	for i := range n {
		fmt.Fprintf(&packages, `,{"SPDXID":"p%d","name":"p"}`, i)
		fmt.Fprintf(&relations, `,{"spdxElementId":"app","relationshipType":"DEPENDS_ON","relatedSpdxElement":"p%d"}`, i)
	}
	start := time.Now()
	d, err := Parse([]byte(`{"spdxVersion":"SPDX-2.3","packages":[{"SPDXID":"app"}` + packages.String() + `],"relationships":[{}` + relations.String() + `]}`))
	if err != nil || len(d.DependsOn["app"]) != n {
		t.Fatalf("%d relations, %v", len(d.DependsOn["app"]), err)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Errorf("took %s", took)
	}
}
