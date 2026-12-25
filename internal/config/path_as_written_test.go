package config

import (
	"errors"
	"io/fs"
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

func TestFilesOpenAsWritten(t *testing.T) {
	if s, err := ReadSecret(asWritten(t, "secret", []byte("lab secret\n"))); err != nil || s != "lab secret" {
		t.Errorf("ReadSecret: %q %v", s, err)
	}
	if _, err := Load(asWritten(t, "dovproxy.yaml", []byte(minimal))); err != nil {
		t.Errorf("Load: %v", err)
	}
	for name, load := range map[string]func(string) (*Config, error){"LoadFence": LoadFence, "LoadReplicate": LoadReplicate} {
		if _, err := load(asWritten(t, "dovproxy.yaml", []byte("x: [\n"))); errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
