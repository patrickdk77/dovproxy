package main

import (
	"bytes"
	"errors"
	"testing"

	"dovproxy/internal/doveconf"
)

type closeFails struct{ bytes.Buffer }

var errCloseFails = errors.New("close failed")

func (c *closeFails) Close() error { return errCloseFails }

func TestRecordFailsWhenTheFixtureCloseFails(t *testing.T) {
	if err := writeFixture(&doveconf.RecordRunner{}, &closeFails{}); !errors.Is(err, errCloseFails) {
		t.Fatalf("got %v, want the Close error", err)
	}
}
