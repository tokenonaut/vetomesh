package main

import (
	"strings"
	"testing"
)

func TestReadEnrollmentChecksEntireInput(t *testing.T) {
	const valid = `{"Socket":"/run/test.sock"}`
	enrolled, err := readEnrollment(strings.NewReader(valid))
	if err != nil || enrolled.Socket != "/run/test.sock" {
		t.Fatal("valid enrollment field was lost")
	}
	for _, invalid := range []string{
		`{"Socket":"/run/test.sock","Socket":"/another"}`,
		`{"Unexpected":true}`,
		valid + strings.Repeat(" ", 4096-len(valid)) + "{}",
	} {
		if _, err := readEnrollment(strings.NewReader(invalid)); err == nil {
			t.Fatal("ambiguous or oversized input was accepted")
		}
	}
}
