package frontend

import (
	"regexp"
	"testing"
)

// %{generate:uuid} and its forms give a random version 4 UUID in the form each names:
// lowercase hex, the record form with dashes, compact without, and microsoft's in
// braces. Two expansions differ.
func TestGenerateUUIDForms(t *testing.T) {
	const rec = `[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`
	for in, shape := range map[string]string{
		"%{generate:uuid}":           "^" + rec + "$",
		"%{generate:uuid:record}":    "^" + rec + "$",
		"%{generate:uuid:compact}":   "^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}$",
		"%{generate:uuid:microsoft}": `^\{` + rec + `\}$`,
	} {
		a, err := varExpand(in, map[string]string{})
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		b, _ := varExpand(in, map[string]string{})
		if !regexp.MustCompile(shape).MatchString(a) || a == b {
			t.Errorf("%s: %q then %q", in, a, b)
		}
	}
}
