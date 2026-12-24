package suppression

import "testing"

func TestIngestResultWarning(t *testing.T) {
	cases := []struct {
		name string
		r    IngestResult
		want string
	}{
		{"nothing left unused", IngestResult{Statements: 3}, ""},
		{"one product", IngestResult{UnmatchedProducts: 1, UnmatchedNames: []string{"urn:x"}},
			"1 product could not be matched, because the document gives no usable purl: urn:x. Nothing was suppressed or triaged for it."},
		{"more products than names", IngestResult{UnmatchedProducts: 5, UnmatchedNames: []string{"urn:x", "urn:y"}},
			"5 products could not be matched, because the document gives no usable purl: urn:x, urn:y and 3 more. Nothing was suppressed or triaged for them."},
		{"contested", IngestResult{Contested: 1},
			"1 not_affected claim was not used, because the same document also says affected or under_investigation about the package."},
		{"both", IngestResult{UnmatchedProducts: 1, UnmatchedNames: []string{"urn:x"}, Contested: 2},
			"1 product could not be matched, because the document gives no usable purl: urn:x. Nothing was suppressed or triaged for it. " +
				"2 not_affected claims were not used, because the same document also says affected or under_investigation about the package."},
	}
	for _, c := range cases {
		if got := c.r.Warning(); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
