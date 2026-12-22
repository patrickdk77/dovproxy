package doveconf

import (
	"context"
	"testing"
)

// Doveconf -n prints an include as "@g = x" and the group's settings only
// in its group block. Each fixture is dovproxy config -record in the image with a
// build that loaded them all. The image's imap-login applied each group: it
// greeted with the nested block's group where doveconf -f printed the twin's
// greeting, answered ID from 127.0.0.1 with "Trusted ID completed.", listened on
// 127.0.0.1 only and greeted with the service block's group. In redefined the config
// defines group @metric_defaults backend again with a login_greeting, which
// doveconf -n leaves out, and imap-login greeted with it.
func TestIncludeGroupRefused(t *testing.T) {
	const unsupported = ": dovproxy does not support include groups: @g = x includes group @g x"
	for _, c := range []struct{ fixture, want string }{
		{"nested", "local 127.0.0.0/8 { remote 127.0.0.0/8 { } }" + unsupported},
		{"trusted", "top level" + unsupported},
		{"listen", "top level" + unsupported},
		{"service", "service imap-login { }" + unsupported},
		{"redefined", "top level: dovproxy does not support include groups: @metric_defaults = backend includes group @metric_defaults backend, which the config defines again; doveconf -P -n @metric_defaults shows it"},
		{"redefined-nested", "namespace inbox { }: dovproxy does not support include groups: @mailbox_defaults = english includes group @mailbox_defaults english, which the config defines again; doveconf -P -n @mailbox_defaults shows it"},
	} {
		t.Run(c.fixture, func(t *testing.T) {
			fx, err := ReadFixture(readFile(t, "testdata/group-"+c.fixture+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			_, err = (&Loader{Runner: fx}).Load(context.Background())
			if err == nil || err.Error() != c.want {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

// builtin has a stats listener, @metric_defaults = backend at the top level with
// metric blocks after it, some with group_by, and @mailbox_defaults = english in
// namespace inbox. redefined-other defines group @metric_defaults proxy again and
// includes @metric_defaults = backend, which Dovecot leaves unchanged.
func TestIncludeBuiltinGroup(t *testing.T) {
	for _, fixture := range []string{"builtin", "redefined-other"} {
		t.Run(fixture, func(t *testing.T) {
			fx, err := ReadFixture(readFile(t, "testdata/group-"+fixture+".txt"))
			if err != nil {
				t.Fatal(err)
			}
			snap, err := (&Loader{Runner: fx}).Load(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if got := len(snap.Listeners); got != 2 {
				t.Fatalf("got %d listeners, want 2", got)
			}
		})
	}
}
