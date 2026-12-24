package suppression

import (
	"fmt"
	"strings"
)

// Warning says what the ingest left unused, in words for the user, or "" when
// it used everything the document says. An ingest that succeeded can have one.
func (r IngestResult) Warning() string {
	var parts []string
	if n := r.UnmatchedProducts; n > 0 {
		names := strings.Join(r.UnmatchedNames, ", ")
		if more := n - len(r.UnmatchedNames); more > 0 {
			names += fmt.Sprintf(" and %d more", more)
		}
		parts = append(parts, fmt.Sprintf("%s could not be matched, because the document gives no usable purl: %s. Nothing was suppressed or triaged for %s.",
			plural(n, "product"), clip(names, 1000), pick(n, "it", "them")))
	}
	if n := r.Contested; n > 0 {
		parts = append(parts, fmt.Sprintf("%s not used, because the same document also says affected or under_investigation about the package.",
			plural(n, "not_affected claim")+pick(n, " was", " were")))
	}
	return strings.Join(parts, " ")
}

func plural(n int, noun string) string {
	return fmt.Sprintf("%d %s", n, noun+pick(n, "", "s"))
}

func pick(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
