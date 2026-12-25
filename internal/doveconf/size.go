package doveconf

import (
	"fmt"
	"math"
	"strconv"
)

// ParseSizeLimit reads a SET_SIZE setting that is a limit: "unlimited", "infinite" and 0
// are no limit, which it returns as 0.
func ParseSizeLimit(v string) (uint64, error) {
	n, err := ParseSize(v)
	if err != nil || n == math.MaxUint64 {
		return 0, err
	}
	return n, nil
}

// ParseCount reads a SET_UINT setting: "unlimited", "infinite" and 0 are no limit.
func ParseCount(v string) (uint64, error) {
	if v == valUnlimited || v == valInfinite {
		return 0, nil
	}
	n, err := strconv.ParseUint(v, 10, 32)
	if err != nil {
		return 0, dovecotError(fmt.Sprintf("Invalid number %s", v))
	}
	return n, nil
}
