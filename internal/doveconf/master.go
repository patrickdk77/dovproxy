package doveconf

import (
	"errors"
	"fmt"
	"strings"
)

// NotPorted is an expansion dovproxy does not port; the text is dovproxy's.
type NotPorted struct{ Msg string }

func (e *NotPorted) Error() string { return e.Msg }

// masterValue is a master setting as settings_get expands it in the master.
func (l *Loader) masterValue(setting, v string) (string, error) {
	if l.Expand == nil || !strings.Contains(v, "%") {
		return v, nil
	}
	x, err := l.Expand(setting, v)
	if err != nil {
		if np := (*NotPorted)(nil); errors.As(err, &np) {
			return "", err
		}
		return "", fmt.Errorf("master settings: Failed to parse configuration: Failed to expand %s setting variables: %w", setting, err)
	}
	return x, nil
}

// masterList expands each element of a boollist the master reads.
func (l *Loader) masterList(setting string, items []string) ([]string, error) {
	var out []string
	for _, it := range items {
		x, err := l.masterValue(setting, it)
		if err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, nil
}

// serviceValue is a service setting as the master uses it.
func serviceValue[T any](l *Loader, setting, v string, parse func(string) (T, error)) (T, error) {
	var zero T
	x, err := l.masterValue(setting, v)
	if err != nil {
		return zero, err
	}
	return parse(x)
}
