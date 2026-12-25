package route

import "slices"

// Users are the users the table in use names, without its default entry, sorted.
func (s *Static) Users() []string {
	t := s.table.Load()
	if t == nil {
		return nil
	}
	out := make([]string, 0, len(t.users))
	for u := range t.users {
		if u != DefaultKey {
			out = append(out, u)
		}
	}
	slices.Sort(out)
	return out
}
