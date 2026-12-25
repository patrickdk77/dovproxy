package route

import (
	"os"
	"path/filepath"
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

func TestLoadFileOpensThePathAsWritten(t *testing.T) {
	users, err := LoadFile(asWritten(t, "routes.yaml", []byte("alice@example.com: b1\n")))
	if err != nil || users["alice@example.com"] != "b1" {
		t.Fatalf("%v %v", users, err)
	}
}
