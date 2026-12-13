package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestRunningComponentCommandRequiresEnrolledInputs(t *testing.T) {
	var output bytes.Buffer
	if exit := run([]string{"running-component", "--help"}, &output); exit != 0 || !strings.Contains(output.String(), "running-component --config FILE") {
		t.Fatalf("installed inventory help = %d, %s", exit, &output)
	}
	output.Reset()
	if exit := run([]string{"running-component", "--config", "untrusted-relative.json"}, &output); exit != 2 ||
		!strings.Contains(output.String(), `"state":"UNKNOWN"`) || !strings.Contains(output.String(), `"activationAuthorized":false`) {
		t.Fatalf("unenrolled input must withhold every claim: %d, %s", exit, &output)
	}
}

func TestComponentMountWitnessCommandRequiresProtectedInputs(t *testing.T) {
	var output bytes.Buffer
	if exit := run([]string{"component-mount-witness", "--help"}, &output); exit != 0 ||
		!strings.Contains(output.String(), "component-mount-witness --config FILE --image-fd FD --lease-fd FD") {
		t.Fatalf("help exit %d: %s", exit, output.String())
	}
	output.Reset()
	if exit := run([]string{"component-mount-witness", "--config", "arbitrary.json", "--image-fd", "3", "--lease-fd", "4"}, &output); exit != 2 ||
		output.String() != "component mount witness unavailable\n" {
		t.Fatalf("untrusted witness exit %d: %s", exit, output.String())
	}
}
