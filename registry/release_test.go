package registry

import "testing"

func TestRelease(t *testing.T) {
	type r [3]string
	for name, c := range map[string]struct {
		a, b r
		same bool
	}{
		"go, both names and v":       {r{"golang", "golang.org/x/net", "0.1.0"}, r{"go", "golang.org/x/net", "v0.1.0"}, true},
		"github in capitals":         {r{"golang", "github.com/Siderolabs/Talos/pkg/x", "v0.11.3"}, r{"go", "github.com/siderolabs/talos/pkg/x", "0.11.3"}, true},
		"folder in capitals":         {r{"go", "github.com/a/b/X", "v1.0.0"}, r{"go", "github.com/a/b/x", "v1.0.0"}, false},
		"another host in capitals":   {r{"go", "example.org/A", "v1.0.0"}, r{"go", "example.org/a", "v1.0.0"}, false},
		"incompatible":               {r{"go", "example.org/a", "v2.0.0+incompatible"}, r{"go", "example.org/a", "v2.0.0"}, false},
		"npm build text":             {r{"npm", "a", "1.0.0+build.5"}, r{"npm", "a", "1.0.0"}, false},
		"npm other build text":       {r{"npm", "a", "1.0.0+build.5"}, r{"npm", "a", "1.0.0+build.6"}, false},
		"go commit":                  {r{"golang", "github.com/A/b", "0.16.1-0.20260928144638-8216e699c2b6"}, r{"go", "github.com/a/b", "v0.16.1-0.20260928144638-8216e699c2b6"}, true},
		"go other commit":            {r{"go", "github.com/a/b", "v0.16.1-0.20260928144638-8216e699c2b6"}, r{"go", "github.com/a/b", "v0.16.1-0.20260928144638-d493240d04f6"}, false},
		"go commit and its release":  {r{"go", "github.com/a/b", "v0.16.1-0.20260928144638-8216e699c2b6"}, r{"go", "github.com/a/b", "v0.16.1"}, false},
		"composer":                   {r{"composer", "Vendor/Pkg", "v1.2.3"}, r{"packagist", "vendor/pkg", "1.2.3"}, true},
		"pypi spelling":              {r{"pip", "Zope.Interface", "5.0RC1"}, r{"pypi", "zope_interface", "5.0rc1"}, true},
		"npm in capitals":            {r{"npm", "JSONStream", "1.0.0"}, r{"npm", "jsonstream", "1.0.0"}, false},
		"npm with v":                 {r{"npm", "a", "v1.0.0"}, r{"npm", "a", "1.0.0"}, true},
		"nuget in capitals":          {r{"nuget", "DevExpress.Data", "1.0-Pre"}, r{"nuget", "devexpress.data", "1.0-pre"}, true},
		"cargo":                      {r{"cargo", "serde_json", "1.0.0"}, r{"cargo", "Serde-Json", "1.0.0"}, true},
		"gem in capitals":            {r{"gem", "RedCloth", "4.3.2"}, r{"rubygems", "redcloth", "4.3.2"}, false},
		"gem":                        {r{"gem", "RedCloth", "4.3.2"}, r{"rubygems", "RedCloth", "4.3.2"}, true},
		"an action's tag":            {r{"github-actions", "actions/checkout", "v4"}, r{"actions", "actions/checkout", "4"}, false},
		"another registry":           {r{"npm", "black", "1.0.0"}, r{"pypi", "black", "1.0.0"}, false},
		"another version":            {r{"npm", "a", "1.0.0"}, r{"npm", "a", "1.0.0-beta"}, false},
		"a registry we do not know":  {r{"conda", "a", "1.0"}, r{"conda", "a", "1.0"}, true},
		"unknown, other letter case": {r{"conda", "a", "1.0"}, r{"conda", "A", "1.0"}, false},
	} {
		a, b := Release(c.a[0], c.a[1], c.a[2]), Release(c.b[0], c.b[1], c.b[2])
		if a == "" || b == "" || (a == b) != c.same {
			t.Errorf("%s: %q and %q, want same = %v", name, a, b, c.same)
		}
	}
	for _, c := range []r{{"npm", "a", ""}, {"npm", "a", "*"}, {"npm", "a", "all"}, {"npm", " ", "1.0.0"}, {"", "a", "1.0.0"}} {
		if got := Release(c[0], c[1], c[2]); got != "" {
			t.Errorf("%q names no release, got %q", c, got)
		}
	}
}
