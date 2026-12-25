package match

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestGithubRepo(t *testing.T) {
	for _, c := range []struct{ name, purl, want string }{
		{"php", "pkg:github/Vulnesis/cli/sast/php@v0.2.11", "vulnesis/cli"},
		{"curl/curl", "", "curl/curl"},
		{"curl", "pkg:github/curl/curl@8.0.0", "curl/curl"},
		{"Vulnesis/cli/license", "pkg:github/Vulnesis/cli@v0.2.11#license", "vulnesis/cli"},
		{"x", "pkg:github/a/b.git@1", "a/b"},
		{"php", "", ""},
		{"php", "pkg:npm/a/b@1", ""},
		{"/php", "", ""},
	} {
		if got := githubRepo(Dependency{Name: c.name, Purl: c.purl, Ecosystem: "github"}); got != c.want {
			t.Errorf("%+v: %q", c, got)
		}
	}
}

func TestGithubPackagesAreFoundByRepository(t *testing.T) {
	for _, eco := range []string{"github", " GitHub "} {
		q := &fakeQuerier{}
		MatchDependencyMust(t, q, Dependency{Name: "php", Version: "v1.0.0", Ecosystem: eco})
		if !slices.ContainsFunc(q.queries, func(s string) bool { return strings.Contains(s, "ANY($1::text[])") && strings.Contains(s, "a.repo") }) {
			t.Errorf("%q is not looked up by repository", eco)
		}
	}
	_, _, _, _, args := githubClauses(Dependency{Name: "php-src", Purl: "pkg:github/php/php-src@8.1.0"})
	if names := args[0].([]string); !slices.Equal(names, []string{"php-src", "php/php-src", "php-src", "php"}) {
		t.Errorf("names: %v", names)
	}
}

// Reads no table, so any database will do.
func TestGithubRecordsMeetTheirOwnRepository(t *testing.T) {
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

	type record struct{ name, vendor, address, repo string }
	const fuzz, hub = "https://google.github.io/oss-fuzz", "https://github.com"
	php := record{"php", "OSS-Fuzz", fuzz, "https://github.com/php/php-src.git"}
	curl := record{"curl", "curl", "", "https://github.com/curl/curl.git"}
	radare2 := record{"radare2", "radareorg", hub, ""}
	for _, c := range []struct {
		name, purl string
		record     record
		want       bool
	}{
		{"php", "pkg:github/Vulnesis/cli/sast/php@v0.2.11", php, false},
		{"php-src", "pkg:github/php/php-src@8.1.0", php, true},
		{"php/php-src", "", php, true},
		{"PHP/php-src", "", record{"PHP", "PHP Group", "", "https://github.com/php/php-src"}, true},
		{"curl", "pkg:github/curl/curl@8.0.0", curl, true},
		{"curl/curl", "", curl, true},
		{"curl", "pkg:github/curl/curl@8.0.0", record{"curl", "OSS-Fuzz", fuzz, "git@github.com:curl/curl.git"}, true},
		{"curl", "pkg:github/someone/curl@8.0.0", curl, false},
		{"curl", "", record{"curl", "curl", "", " https://github.com/curl/curl "}, false},
		{"curl/curl", "", record{"curl", "curl", "", " https://github.com/curl/curl "}, true},
		// A package or a record that is known by no more than its name.
		{"radare2", "", radare2, true},
		{"radare2", "pkg:github/radareorg/radare2@6.0.4", radare2, true},
		{"radare2", "", record{"radare2", "radareorg", hub + "/radareorg/radare2", ""}, true},
		{"php", "", php, false},
		{"binutils", "pkg:github/bminor/binutils@2.40", record{"binutils", "OSS-Fuzz", fuzz, ""}, false},
		{"curl", "pkg:github/curl/curl@8.0.0", record{"curl", "", "", ""}, false},
		// A mirror: the record names the project's home on another host.
		{"libxml2", "pkg:github/GNOME/libxml2@2.9.0", record{"libxml2", "OSS-Fuzz", fuzz, "https://gitlab.gnome.org/GNOME/libxml2.git"}, false},
		{"curl", "pkg:github/curl/curl@8.0.0", record{"curl", "", "https://notgithub.com/curl/curl", ""}, false},
		{"actions/checkout", "pkg:github/actions/checkout@v5", record{"actions/checkout", "actions", hub + "/marketplace?type=actions", ""}, true},
		{"checkout", "pkg:github/actions/checkout@v5", record{"actions/checkout", "actions", hub, ""}, true},
		{"checkout", "pkg:github/other/checkout@v5", record{"actions/checkout", "actions", hub, ""}, false},
		{"radare2", "pkg:github/radareorg/radare2@6.0.4", record{"radare2", "x", hub + "/fork/radare2", ""}, false},
		{"radareorg/radare2", "", radare2, true},
		// The package's name must be the repository's.
		{"php", "pkg:github/Vulnesis/cli/sast/php@v0.2.11", record{"php", "PHP Group", hub, ""}, false},
		{"Vulnesis/cli/license", "pkg:github/Vulnesis/cli@v0.2.11#license", record{"license", "x", hub, ""}, false},
		// An address that ends at the owner.
		{"moodle", "pkg:github/moodle/moodle@4.1", record{"moodle", "Moodle", hub + "/moodle", ""}, true},
		{"moodle/moodle", "", record{"moodle", "Moodle", hub + "/moodle/", ""}, true},
		{"moodle", "pkg:github/someone/moodle@4.1", record{"moodle", "Moodle", hub + "/moodle", ""}, false},
		{"moodle", "", record{"moodle", "Moodle", hub + "/moodle", ""}, true},
		{"checkout", "pkg:github/actions/checkout@v5", record{"checkout", "actions", hub + "/marketplace?type=actions", ""}, true},
		// "composer" is a registry's vendor and a project of its own.
		{"composer", "pkg:github/composer/composer@2.0.0", record{"composer", "composer", "", hub + "/composer/composer"}, true},
		{"otp", "pkg:github/erlang/otp@27.0", record{"otp", "Erlang", hub, hub + "/erlang/otp"}, true},
		{"composer/composer", "", record{"composer/composer", "Composer", "https://repo.packagist.org", hub + "/composer/composer"}, false},
		{"requests", "pkg:github/psf/requests@2.0.0", record{"requests", "PyPI", "https://pypi.org/simple", hub + "/psf/requests"}, false},
		// The versions of a registry's package are not those of the repository.
		{"requests", "pkg:github/psf/requests@2.0.0", record{"requests", "PyPI", "https://pypi.org", hub + "/psf/requests"}, false},
	} {
		nameA, nameAI, ecoA, ecoAI, args := githubClauses(Dependency{Name: c.name, Purl: c.purl, Ecosystem: "github"})
		args = append(args, c.record.name, c.record.vendor, c.record.address, c.record.repo)
		for alias, where := range map[string]string{"a": nameA + " AND " + ecoA, "ai": nameAI + " AND " + ecoAI} {
			var got bool
			if err := conn.QueryRow(ctx, fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM (SELECT $7::text AS "packageName", NULL::text AS product,
				NULLIF($8::text, '') AS vendor, NULLIF($9::text, '') AS "collectionURL", NULLIF($10::text, '') AS repo) %s WHERE %s)`, alias, where),
				args...).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Errorf("%s: %q %q and %+v: %v, want %v", alias, c.name, c.purl, c.record, got, c.want)
			}
		}
	}
}
