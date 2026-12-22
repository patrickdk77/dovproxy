package doveconf

import "testing"

// Str_parse_get_bool compares with strcasecmp, which folds ASCII only.
func TestParseBoolASCIIOnly(t *testing.T) {
	for v, want := range map[string]bool{"YeS": true, "Y": true, "1": true, "No": false} {
		if got, err := ParseBool(v); err != nil || got != want {
			t.Errorf("ParseBool(%q) = %v, %v", v, got, err)
		}
	}
	for _, v := range []string{"ye\u017f", "\u017f", "n\u00f6"} {
		if got, err := ParseBool(v); err == nil {
			t.Errorf("ParseBool(%q) = %v, want an error", v, got)
		}
	}
}
