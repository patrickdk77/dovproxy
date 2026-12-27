package replicate

import (
	"maps"
	"slices"
	"testing"
)

// A second change to a script after a sync that replayed the first and then failed
// before it saved a list still replays: the other side holds the script under the
// name the first replay gave it. The in-sync cases have the second change observed
// between the two reads of one sync, as a mark numbered 0.
func TestReplayAfterAReplayWhoseSyncFailed(t *testing.T) {
	saved := sl("", "x", "h")
	for _, c := range []struct {
		name   string
		src    *SieveList
		dst    *SieveList
		marks  []sieveMark
		want   []sieveOp
		dstEnd *SieveList
	}{
		{"rename then delete", sl(""), sl("", "y", "h"),
			[]sieveMark{{Kind: markRename, Name: "x", NewName: "y", Seq: 1}, {Kind: markDelete, Name: "y", Seq: 2}},
			[]sieveOp{{Op: opDelete, Name: "y"}}, sl("")},
		{"rename twice", sl("", "z", "h"), sl("", "y", "h"),
			[]sieveMark{{Kind: markRename, Name: "x", NewName: "y", Seq: 1}, {Kind: markRename, Name: "y", NewName: "z", Seq: 2}},
			[]sieveOp{{Op: opRename, Name: "y", NewName: "z"}}, sl("", "z", "h")},
		{"rename then a delete observed in the sync", sl(""), sl("", "y", "h"),
			[]sieveMark{{Kind: markRename, Name: "x", NewName: "y", Seq: 1}, {Kind: markDelete, Name: "y"}},
			[]sieveOp{{Op: opDelete, Name: "y"}}, sl("")},
		{"rename then a rename observed in the sync", sl("", "z", "h"), sl("", "y", "h"),
			[]sieveMark{{Kind: markRename, Name: "x", NewName: "y", Seq: 1}, {Kind: markRename, Name: "y", NewName: "z"}},
			[]sieveOp{{Op: opRename, Name: "y", NewName: "z"}}, sl("", "z", "h")},
		{"a later name with other content stays", sl(""), sl("", "y", "h9"),
			[]sieveMark{{Kind: markRename, Name: "x", NewName: "y", Seq: 1}, {Kind: markDelete, Name: "y", Seq: 2}},
			nil, sl("", "y", "h9")},
	} {
		dst := c.dst.clone()
		_, _, ops := replayScripts(saved, c.src, dst, c.marks)
		if !slices.Equal(ops, c.want) {
			t.Errorf("%s: ops %+v, want %+v", c.name, ops, c.want)
		}
		if !maps.Equal(dst.Scripts, c.dstEnd.Scripts) {
			t.Errorf("%s: the other side ends with %v, want %v", c.name, dst.Scripts, c.dstEnd.Scripts)
		}
	}
}

// A rename the sync observed onto a saved name that a numbered rename moved away
// replays: the observed step counts as later than every numbered mark.
func TestObservedRenameOntoAMovedSavedName(t *testing.T) {
	saved := sl("", "a", "ha", "c", "hc")
	src := sl("", "c", "ha", "d", "hc")
	dst := sl("", "a", "ha", "d", "hc")
	marks := []sieveMark{{Kind: markRename, Name: "c", NewName: "d", Seq: 3}, {Kind: markRename, Name: "a", NewName: "c"}}
	renamed, _, ops := replayScripts(saved, src, dst, marks)
	if want := []sieveOp{{Op: opRename, Name: "a", NewName: "c"}}; !slices.Equal(ops, want) {
		t.Errorf("ops %+v, want %+v", ops, want)
	}
	if renamed["a"] != "c" || renamed["c"] != "d" {
		t.Errorf("renamed %v", renamed)
	}
	if want := sl("", "c", "ha", "d", "hc"); !maps.Equal(dst.Scripts, want.Scripts) {
		t.Errorf("the other side ends with %v", dst.Scripts)
	}
	older := []sieveMark{{Kind: markRename, Name: "o", NewName: "p", Seq: 5}, {Kind: markRename, Name: "p", NewName: "q"},
		{Kind: markRename, Name: "q", NewName: "r", Seq: 3}}
	if chain, steps := renameChain(older, "o", sl("", "r", "h")); len(steps) != 2 || !slices.Equal(chain, []string{"o", "p", "q"}) {
		t.Errorf("after an observed step the chain took a numbered step older than the one before: %v %+v", chain, steps)
	}
}

// Two gone scripts with the same content can't both be renamed to the one new script:
// the second counts as deleted.
func TestObservedMarksTakeEachNewNameOnce(t *testing.T) {
	got := observedMarks("a", "db", sl("", "x", "h", "y", "h"), sl("", "z", "h"))
	want := []sieveMark{{Side: "a", Kind: markRename, Name: "x", NewName: "z", DB: "db"}, {Side: "a", Kind: markDelete, Name: "y", DB: "db"}}
	if !slices.Equal(got, want) {
		t.Errorf("marks %+v, want %+v", got, want)
	}
}
