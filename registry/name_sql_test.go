package registry

import (
	"context"
	"os"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5"
)

func TestSpellings(t *testing.T) {
	if got := Spellings("rubygems"); !slices.Equal(got, []string{"gem", "rubygems"}) {
		t.Errorf("rubygems: %v", got)
	}
	if got := Spellings("unknown"); got != nil {
		t.Errorf("unknown: %v", got)
	}
}

func TestNameSQL(t *testing.T) {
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
	for _, s := range append([]string{"", "deb", "nothing", " NPM ", "PyPI", "Golang"}, func() (all []string) {
		for s := range spellings {
			all = append(all, s)
		}
		return
	}()...) {
		var got string
		if err := conn.QueryRow(ctx, `SELECT `+NameSQL("$1::text"), s).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if want := Name(s); got != want {
			t.Errorf("%q: SQL says %q, Go says %q", s, got, want)
		}
	}
}
