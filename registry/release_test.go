package registry

import (
	"strings"
	"testing"
)

var (
	hash   = strings.Repeat("0a", 20)
	digest = "sha256:" + strings.Repeat("0a", 32)
)

func TestRelease(t *testing.T) {
	type r [3]string
	for name, c := range map[string]struct {
		a, b r
		same bool
	}{
		"go, both names and v":       {r{"golang", "golang.org/x/net", "0.1.0"}, r{"go", "golang.org/x/net", "v0.1.0"}, true},
		"github in capitals":         {r{"golang", "github.com/Example/Tool/pkg/x", "v0.11.3"}, r{"go", "github.com/example/tool/pkg/x", "0.11.3"}, false},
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
		"go commit, another folder":  {r{"go", "github.com/A/b/X", "v0.0.0-20260928144638-8216e699c2b6"}, r{"go", "github.com/a/b/x", "v0.0.0-20260928144638-8216e699c2b6"}, false},
		"go, its page":               {r{"go-dev", "example.org/a", "v1.0.0"}, r{"golang", "example.org/a", "1.0.0"}, true},
		"an action's commit":         {r{"github-actions", "example/build", hash}, r{"actions", "example/build", hash}, true},
		"image and image":            {r{"oci", "tool", digest}, r{"docker", "tool", digest}, false},
		"image, one type":            {r{"docker", "example/tool", digest}, r{"docker", "example/tool", digest}, true},
		"cask and formula":           {r{"homebrew-cask", "tool", "1.0"}, r{"homebrew", "tool", "1.0"}, false},
		"chainguard and wolfi":       {r{"chainguard", "tool", "1.0-r0"}, r{"wolfi", "tool", "1.0-r0"}, false},
		"npm, early release":         {r{"npm", "a", "v15.0.0-canary.4"}, r{"npm", "a", "15.0.0-canary.4"}, true},
		"maven":                      {r{"maven", "org.example:a", "1.0"}, r{"maven", "org.example:a", "1.0.0"}, false},
		"snapshot elsewhere":         {r{"npm", "a", "1.0.0-SNAPSHOT"}, r{"npm", "a", "1.0.0-SNAPSHOT"}, true},
		"swift commit":               {r{"swift", "example/tool", hash}, r{"swift", "example/tool", hash}, true},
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
	for _, c := range []r{
		{"npm", "a", ""}, {"npm", "a", "*"}, {"npm", "a", "all"}, {"npm", " ", "1.0.0"}, {"", "a", "1.0.0"},
		{"npm", "a", "latest"}, {"npm", "a", "1.x"}, {"npm", "a", "^1.0.0"}, {"npm", "a", ">=1.0.0 <2"}, {"npm", "a\n1", "1.0.0"},
		{"deb", "a", "1.0-1"}, {"rpm", "a", "1.0-1"}, {"apk", "a", "1.0-r1"},
		{"github-actions", "example/build", "v4"}, {"actions", "example/build", "v4.0.0"}, {"actions", "example/build", hash[:7]},
		{"github", "example/build", "v1.0.0"},
		{"docker", "example/tool", "1.0.0"}, {"oci", "tool", "latest"}, {"dockerhub", "example/tool", "3.20"}, {"container", "tool", "1"},
		{"npm", "a", "4"}, {"npm", "a", "1.2"}, {"npm", "a", "v1"}, {"npm", "a", "next-14"}, {"npm", "a", "release-1.2"}, {"npm", "a", "1.0.0/2"},
		{"cargo", "a", "1.2"}, {"go", "example.org/a", "v1"}, {"golang", "example.org/a", "release-1.2"},
		{"maven", "org.example:a", "1.0-SNAPSHOT"}, {"maven", "org.example:a", "${lib2.version}"}, {"maven", "${group2}:a", "1.0"},
		{"clojars", "org.example:a", "1.0.0-SNAPSHOT"}, {"swift", "example/tool", "1.0.0"}, {"carthage", "example/tool", "1.0.0"}, {"terraform", "example/tool/aws", "1.0.0"},
		{"packagist", "example/tool", "dev-main"}, {"composer", "example/tool", "1.x-dev"}, {"composer", "example/tool", "2.1-dev"}, {"composer", "example/tool", "dev-fix-2"},
	} {
		if got := Release(c[0], c[1], c[2]); got != "" {
			t.Errorf("%q names no release, got %q", c, got)
		}
	}
}
