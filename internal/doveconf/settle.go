package doveconf

import "context"

// SettleHeredocs parses out, the output of a doveconf run with filters, as the
// loader parses a run's output: it settles each HeredocAmbiguity by asking
// doveconf -h -P, through run with o, for the key at the ambiguous path with
// the same filters.
func SettleHeredocs(ctx context.Context, run Runner, o RunOpts, out []byte, filters []string) (*Block, error) {
	return (&Loader{Runner: run}).parseOut(ctx, out, o, filters)
}
