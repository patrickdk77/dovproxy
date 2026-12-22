package doveconf

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// A relative <file path is watched in dovecot.conf's directory only where the file
// there holds what the -x dump shows, in quotes where value_need_quote puts them.
func TestFileRefsRelative(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"a": "plain text", "b": "ends in a newline\n", "c": "not what -x shows"} {
		os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644)
	}
	raw := "login_greeting = <a\nlocal_name x.test {\n  login_greeting = <b\n}\nlocal_name y.test {\n  login_greeting = <c\n}\n" +
		"local_name z.test {\n  login_greeting = </abs/greeting\n}\n"
	x := "login_greeting = plain text\nlocal_name x.test {\n  login_greeting = \"ends in a newline\n\"\n}\nlocal_name y.test {\n" +
		"  login_greeting = what an included file's directory holds\n}\nlocal_name z.test {\n  login_greeting = abs\n}\n"
	refs, unwatched := FileRefs([]byte(raw), []byte(x), dir)
	if want := []string{"/abs/greeting", dir + "/a", dir + "/b"}; !slices.Equal(refs, want) {
		t.Errorf("refs %q, want %q", refs, want)
	}
	if !slices.Equal(unwatched, []string{"c"}) {
		t.Errorf("unwatched %q, want [c]", unwatched)
	}
	refs, unwatched = FileRefs([]byte(raw), nil, dir)
	if !slices.Equal(refs, []string{"/abs/greeting"}) || !slices.Equal(unwatched, []string{"a", "b", "c"}) {
		t.Errorf("without a -x dump: refs %q, unwatched %q", refs, unwatched)
	}
}
