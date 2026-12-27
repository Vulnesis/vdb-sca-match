package registry

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

// rows are shapes stored in "CVEAffected" today.
var rows = []struct{ url, vendor, want string }{
	{"https://formulae.brew.sh", "homebrew", "homebrew"},
	{"https://registry.npmjs.org", "npm", "npm"},
	{"https://registry.npmjs.org", "zalastax", "npm"}, // a person
	{"https://registry.npmjs.org/", "unknown", "npm"},
	{"https://registry.npmjs.org", "PyPI", "npm"}, // the address wins
	{"https://pypi.python.org", "PyPI", "pypi"},
	{"", "PyPI", "pypi"},
	{"", "Debian:14", "debian"},
	{"", "VSCode:https://open-vsx.org", "openvsx"},
	{"", "VSCode", "vscode"},
	{"", "crates.io", "cargo"},
	{"https://images.chainguard.dev", "chainguard", "wolfi"},
	{"https://aur.archlinux.org", "aur", "aur"},
	{"https://security.archlinux.org", "arch", "arch"},
	{"https://open-vsx.org", "unknown", "openvsx"},
	{"https://github.com/marketplace?type=actions", "tj-actions", "github-actions"},
	{"", "GitHub Actions", "github-actions"},
	{"https://registry.terraform.io", "hashicorp", "terraform"},
	{"", "terraform", ""},              // the product
	{"", "github.com", ""},             // where a Go module is hosted
	{"https://example.com", "npm", ""}, // an address we do not know
	{"https://bitnami.com", "Bitnami", "bitnami"},
	{"https://bitnami.com", "npm", "bitnami"},
	{"", "Bitnami", "bitnami"},
	{"", "DHI", "dhi"},
	{"", "Azure Linux:3", "azurelinux"},
	{"pkg:rpm/mageia/kernel?arch=source&distro=mageia-8", "Mageia", "mageia"},
	{"", "Mageia:9", "mageia"},
	{"https://conan.io", "ConanCenter", "conan"},
	{"", "TuxCare:npm", ""}, // their build of npm's package
	{"", "Echo:PyPi", ""},
	{"", "TuxCare:Ubuntu:18.04", "tuxcare"},
	{"", "Echo", "echo"},
	{"", "djangoproject", ""}, // the maker of the software
	{"", "unknown", ""},
	{"", "", ""},
	{"", "o'brien", ""},
}

func TestOf(t *testing.T) {
	for _, r := range rows {
		if got := Of(r.url, r.vendor); got != r.want {
			t.Errorf("Of(%q, %q) = %q, want %q", r.url, r.vendor, got, r.want)
		}
	}
}

func TestName(t *testing.T) {
	for in, want := range map[string]string{
		"npm": "npm", "golang": "go", "go-dev": "go", "composer": "packagist", "gem": "rubygems",
		"homebrew-cask": "homebrew", "homebrew-bottle": "homebrew", "vscode-extension": "vscode", "chainguard": "wolfi", "PyPI": "pypi",
		"docker": "dockerhub", "oci": "dockerhub", "container": "dockerhub", "actions": "github-actions",
		"githubactions": "github-actions", "github-actions": "github-actions", "terraform": "terraform", "deb": "",
		"conda": "", "helm": "", "bitnami": "", "tuxcare": "", "mageia": "", // a caller keeps every row for these
		"vulnesis": "", "": "",
	} {
		if got := Name(in); got != want {
			t.Errorf("Name(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNoSingle(t *testing.T) {
	for in, want := range map[string]bool{"deb": true, "RPM": true, "apk": true, "npm": false, "debian": false, "conda": false, "": false} {
		if got := NoSingle(in); got != want {
			t.Errorf("NoSingle(%q) = %v, want %v", in, got, want)
		}
		if want && Name(in) != "" {
			t.Errorf("%q has the registry %q and is said to have none", in, Name(in))
		}
	}
}

// One address or vendor under two registries would make the answer depend on
// the order of a map.
func TestTablesDoNotOverlap(t *testing.T) {
	seen := map[string]string{}
	for _, table := range []map[string]struct {
		URLs    []string
		Vendors []string
	}{Evidence, more, builders} {
		for eco, ev := range table {
			for _, k := range append(append([]string{}, ev.URLs...), ev.Vendors...) {
				if k != strings.TrimRight(strings.ToLower(k), "/") {
					t.Errorf("%s: %q must be lower case without a slash at the end", eco, k)
				}
				if other, ok := seen[k]; ok && other != eco {
					t.Errorf("%q belongs to %s and %s", k, other, eco)
				}
				seen[k] = eco
			}
		}
	}
}

// The SQL and the Go answer must be the same for every row.
func TestOfSQLMatchesOf(t *testing.T) {
	dsn := os.Getenv("SCA_MATCH_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("SCA_MATCH_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	check := func(url, vendor any, u, v string) {
		t.Helper()
		var got string
		if err := conn.QueryRow(ctx, `SELECT `+OfSQL("a")+` FROM (SELECT $1::text AS "collectionURL", $2::text AS vendor) a`, url, vendor).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if want := Of(u, v); got != want {
			t.Errorf("(%q, %q): SQL says %q, Go says %q", u, v, got, want)
		}
	}
	for _, r := range rows {
		check(r.url, r.vendor, r.url, r.vendor)
	}
	check(nil, nil, "", "")
	check(nil, "npm", "", "npm")
	for u := range urlRegistry {
		check(strings.ToUpper(u)+"/", "x", strings.ToUpper(u)+"/", "x")
	}
	for v := range wholeVendor {
		check("", strings.ToUpper(v), "", strings.ToUpper(v))
	}
	for v := range vendorRegistry {
		check("", strings.ToUpper(v)+":1", "", strings.ToUpper(v)+":1")
	}
}
