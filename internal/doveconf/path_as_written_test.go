package doveconf

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// asWritten makes dir/link, a symlink to dir/sub/inner, writes data to dir/sub/name
// and returns dir/link/../name. The kernel opens that path as dir/sub/name, while
// filepath.Clean would make it dir/name, which does not exist.
func asWritten(t *testing.T, name string, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "sub", "inner"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("sub", "inner"), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", name), data, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir + "/link/../" + name
}

func TestFileValuesOpenAsWritten(t *testing.T) {
	p := asWritten(t, "greeting", []byte("plain text"))
	if v, ok := (&Loader{}).knownValue("<" + p); !ok || v != "plain text" {
		t.Errorf("knownValue: %q %v", v, ok)
	}
	dir, rel := strings.TrimSuffix(p, "/link/../greeting"), "link/../greeting"
	refs, unwatched := FileRefs([]byte("login_greeting = <"+rel+"\n"), []byte("login_greeting = plain text\n"), dir)
	if !slices.Equal(refs, []string{dir + "/" + rel}) || len(unwatched) != 0 {
		t.Errorf("FileRefs: refs %q, unwatched %q", refs, unwatched)
	}
}
