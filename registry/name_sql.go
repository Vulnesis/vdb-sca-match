package registry

import (
	"slices"
	"strings"
)

// spellings are the names an ecosystem column can have for the registries Name knows.
var spellings = func() map[string]string {
	out := map[string]string{}
	for _, s := range []string{"golang", "gem", "composer", "python", "pip"} {
		out[s] = Name(s)
	}
	for s := range sameAs {
		out[s] = Name(s)
	}
	for s := range Evidence {
		out[s] = s
	}
	for s := range more {
		out[s] = s
	}

	return out
}()

// NameSQL is Name for an ecosystem column.
func NameSQL(col string) string { return `(` + caseOf(`lower(btrim(`+col+`))`, spellings) + `)` }

// Spellings are all names of a registry in an ecosystem column, for a lookup by index.
func Spellings(name string) []string {
	var out []string
	for s, n := range spellings {
		if n == name {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, strings.Compare)

	return out
}
